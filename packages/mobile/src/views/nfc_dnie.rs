//! Contactless Spanish DNIe 3.0 / 4.0 NFC signing UI panel shared by Android and iOS.

use super::signing_review::ReviewDetails;
use dioxus::prelude::*;
use firmica_core::signing::SigningReview;
use firmica_signing::format::Format;
use mobile::nfc_dnie::{validate_can, NfcDnieCertificate, NfcDnieError};
use secrecy::SecretString;
use ui::{tr, Button, ButtonVariant, Input, SelectedDocument};
use zeroize::Zeroizing;

fn nfc_available() -> bool {
    #[cfg(target_os = "android")]
    {
        crate::android::nfc::available()
    }
    #[cfg(target_os = "ios")]
    {
        mobile::ios::nfc::available()
    }
}

fn error_message(err: NfcDnieError, es: bool) -> String {
    match err {
        NfcDnieError::Unavailable => tr(
            es,
            "NFC no está disponible o está desactivado en este dispositivo.",
            "NFC is unavailable or disabled on this device.",
        )
        .to_owned(),
        NfcDnieError::Cancelled => tr(es, "Operación NFC cancelada.", "NFC operation cancelled.").to_owned(),
        NfcDnieError::TagLost => tr(
            es,
            "Se perdió la conexión NFC con el DNIe. Mantén la tarjeta inmóvil e inténtalo de nuevo.",
            "Lost NFC contact with the DNIe. Hold the card steady and try again.",
        )
        .to_owned(),
        NfcDnieError::CanIncorrect => tr(
            es,
            "El CAN de 6 dígitos del DNIe no es correcto.",
            "The 6-digit DNIe CAN is incorrect.",
        )
        .to_owned(),
        NfcDnieError::PinIncorrect { retries_left: Some(n) } => {
            if es {
                format!("PIN del DNIe incorrecto (quedan {n} intentos).")
            } else {
                format!("Incorrect DNIe PIN ({n} attempts remaining).")
            }
        }
        NfcDnieError::PinIncorrect { retries_left: None } => tr(
            es,
            "PIN del DNIe incorrecto.",
            "Incorrect DNIe PIN.",
        )
        .to_owned(),
        NfcDnieError::PinLocked => tr(
            es,
            "El PIN del DNIe está bloqueado (0 intentos). Desbloquéalo con tu PUK.",
            "The DNIe PIN is locked (0 attempts left). Unblock it with your PUK.",
        )
        .to_owned(),
        NfcDnieError::NoCertificates => tr(
            es,
            "No se encontraron certificados de firma en el DNIe.",
            "No signing certificates were found on the tapped DNIe.",
        )
        .to_owned(),
        NfcDnieError::SigningFailed => tr(
            es,
            "No se pudo completar la firma con el DNIe NFC.",
            "Could not complete signing with the contactless DNIe.",
        )
        .to_owned(),
    }
}

/// Embedded contactless DNIe NFC flow inside mobile document signing.
#[component]
pub(crate) fn NfcDniePanel(
    es: bool,
    busy: bool,
    document: Option<SelectedDocument>,
    format: Format,
    on_signed: EventHandler<(String, Vec<u8>)>,
) -> Element {
    let mut can_input = use_signal(|| Zeroizing::new(String::new()));
    let mut pin_input = use_signal(|| Zeroizing::new(String::new()));
    let mut certs = use_signal(Vec::<NfcDnieCertificate>::new);
    let mut selected_idx = use_signal(|| 0usize);
    let mut acknowledged = use_signal(|| false);
    let mut working = use_signal(|| false);
    let mut message = use_signal(|| None::<String>);

    if !nfc_available() {
        return rsx! {};
    }

    let read_card = move |_| {
        if busy || working() {
            return;
        }
        let can_val = match validate_can(&can_input.read()) {
            Ok(c) => c,
            Err(e) => {
                message.set(Some(error_message(e, es)));
                return;
            }
        };
        working.set(true);
        message.set(Some(
            tr(
                es,
                "Acerca tu DNIe a la antena NFC del teléfono…",
                "Hold your DNIe against the phone's NFC antenna…",
            )
            .to_owned(),
        ));
        spawn(async move {
            #[cfg(target_os = "android")]
            let outcome = crate::android::nfc::discover_dnie(can_val).await;
            #[cfg(target_os = "ios")]
            let outcome =
                tokio::task::spawn_blocking(move || mobile::ios::nfc::discover_dnie(&can_val, es))
                    .await
                    .unwrap_or(Err(NfcDnieError::SigningFailed));

            match outcome {
                Ok(found) => {
                    let default_i = found
                        .iter()
                        .position(|c| c.label.contains("CertFirma"))
                        .unwrap_or(0);
                    certs.set(found);
                    selected_idx.set(default_i);
                    acknowledged.set(false);
                    message.set(None);
                }
                Err(err) => {
                    message.set(Some(error_message(err, es)));
                }
            }
            working.set(false);
        });
    };

    let sign_now = move |_| {
        if busy || working() || !acknowledged() {
            return;
        }
        let Some(doc) = document.clone() else {
            return;
        };
        let Some(cert) = certs.read().get(selected_idx()).cloned() else {
            return;
        };
        let can_val = match validate_can(&can_input.read()) {
            Ok(c) => c,
            Err(e) => {
                message.set(Some(error_message(e, es)));
                return;
            }
        };
        let pin_raw = std::mem::take(&mut *pin_input.write());
        if pin_raw.is_empty() {
            message.set(Some(
                tr(es, "Introduce el PIN de tu DNIe.", "Enter your DNIe PIN.").to_owned(),
            ));
            return;
        }
        let pin_val = SecretString::from((*pin_raw).clone());
        let fmt = format.clone();
        working.set(true);
        message.set(Some(
            tr(
                es,
                "Acerca de nuevo tu DNIe al teléfono para firmar…",
                "Hold your DNIe against the phone again to sign…",
            )
            .to_owned(),
        ));
        spawn(async move {
            let (name, bytes) = doc.into_signing_input();
            let filename = ui::signed_filename(&name, fmt.extension());
            let prepared = SigningReview::prepare(
                name,
                bytes,
                &cert.identity(),
                &cert.capabilities,
                cert.default_algorithm,
                fmt,
            );
            let Ok(review) = prepared else {
                message.set(Some(error_message(NfcDnieError::SigningFailed, es)));
                working.set(false);
                return;
            };
            let approved = review.approve();
            #[cfg(target_os = "android")]
            let signed = crate::android::nfc::sign_with_dnie(cert, can_val, pin_val, move |key| {
                approved
                    .sign(key)
                    .map_err(|_| firmica_signing::SigningError::BackendFailure)
            })
            .await;
            #[cfg(target_os = "ios")]
            let signed = tokio::task::spawn_blocking(move || {
                mobile::ios::nfc::sign_with_dnie(&cert, can_val, pin_val, es, move |key| {
                    approved
                        .sign(key)
                        .map_err(|_| firmica_signing::SigningError::BackendFailure)
                })
            })
            .await
            .unwrap_or(Err(NfcDnieError::SigningFailed));

            match signed {
                Ok(out_bytes) => {
                    acknowledged.set(false);
                    message.set(None);
                    on_signed.call((filename, out_bytes));
                }
                Err(err) => {
                    message.set(Some(error_message(err, es)));
                }
            }
            working.set(false);
        });
    };

    let selected_cert = certs.read().get(selected_idx()).cloned();
    let _ = std::marker::PhantomData::<ReviewDetails>;

    rsx! {
        ui::Collapsible { title: tr(es, "DNIe 3.0 / 4.0 por NFC (sin contacto)", "Contactless Spanish DNIe 3.0 / 4.0 (NFC)").to_owned(),
            div { class: "stack",
                label { class: "field-label", {tr(es, "CAN del DNIe (6 dígitos en el anverso)", "DNIe 6-digit CAN (printed on front)")}
                    Input {
                        r#type: "text",
                        inputmode: "numeric",
                        maxlength: "6",
                        autocomplete: "off",
                        disabled: busy || working(),
                        oninput: move |event: FormEvent| can_input.set(Zeroizing::new(event.value())),
                    }
                }
                Button {
                    variant: ButtonVariant::Primary,
                    disabled: busy || working(),
                    onclick: read_card,
                    {tr(es, "Leer certificados del DNIe por NFC", "Tap DNIe to read certificates")}
                }
                if !certs.read().is_empty() {
                    label { class: "field-label", {tr(es, "Certificado del DNIe", "DNIe certificate")}
                        select {
                            class: "dx-input",
                            disabled: busy || working(),
                            onchange: move |event| {
                                if let Ok(idx) = event.value().parse::<usize>() {
                                    selected_idx.set(idx);
                                }
                            },
                            for (idx, cert) in certs.read().iter().enumerate() {
                                option { key: "{idx}", value: "{idx}", selected: idx == selected_idx(), "{cert.label}" }
                            }
                        }
                    }
                    if let Some(cert) = &selected_cert {
                        if let Some(left) = cert.pin_retries_left {
                            p { role: "status",
                                if es { "Intentos de PIN restantes: {left}" } else { "PIN attempts remaining: {left}" }
                            }
                        }
                        label { class: "field-label", {tr(es, "PIN del DNIe", "DNIe PIN")}
                            Input {
                                r#type: "password",
                                autocomplete: "off",
                                maxlength: "64",
                                disabled: busy || working(),
                                oninput: move |event: FormEvent| pin_input.set(Zeroizing::new(event.value())),
                            }
                        }
                        ui::CheckField {
                            checked: acknowledged(),
                            disabled: busy || working(),
                            on_change: move |checked| acknowledged.set(checked),
                            {tr(es, "Autorizo firmar el documento revisado con este certificado del DNIe.", "I authorize signing the reviewed document with this DNIe certificate.")}
                        }
                        Button {
                            variant: ButtonVariant::Primary,
                            disabled: busy || working() || !acknowledged(),
                            onclick: sign_now,
                            {tr(es, "Acercar DNIe y firmar", "Tap DNIe and sign")}
                        }
                    }
                }
                if let Some(msg) = message.read().as_ref() {
                    p { role: "status", "{msg}" }
                }
            }
        }
    }
}
