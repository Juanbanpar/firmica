//! Contactless Spanish DNIe 3.0 / 4.0 NFC selection and signing UI components
//! shared by Android (`IsoDep`) and iOS (`CoreNFC`).
//!
//! Selecting a DNIe certificate in Step 2 routes the user through Step 3 (PDF visible
//! placement, format, policy, and AdES level) and Step 4 (`ReviewSummary` + consent +
//! controlled PIN entry) before the final signing tap — never bypassing review.

use dioxus::prelude::*;
use mobile::nfc_dnie::{validate_can, NfcDnieCertificate, NfcDnieError};
use secrecy::{ExposeSecret, SecretString};
#[cfg(target_os = "android")]
use ui::ButtonSize;
use ui::{tr, Alert, AlertVariant, Badge, BadgeVariant, Button, ButtonVariant, Input};

/// Selected contactless DNIe certificate together with its validated 6-digit CAN
/// (held strictly in memory for the final PACE signing tap).
#[derive(Clone)]
pub(crate) struct NfcDnieSelection {
    pub cert: NfcDnieCertificate,
    pub can: SecretString,
}

impl PartialEq for NfcDnieSelection {
    fn eq(&self, other: &Self) -> bool {
        self.cert == other.cert && self.can.expose_secret() == other.can.expose_secret()
    }
}

/// Platform-neutral NFC readiness state for mobile UI.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum NfcState {
    Unsupported,
    #[cfg_attr(target_os = "ios", allow(dead_code))]
    Disabled,
    Enabled,
}

pub(crate) fn nfc_state() -> NfcState {
    #[cfg(target_os = "android")]
    {
        match crate::android::nfc::hardware_state() {
            crate::android::nfc::NfcHardwareState::Enabled => NfcState::Enabled,
            crate::android::nfc::NfcHardwareState::Disabled => NfcState::Disabled,
            crate::android::nfc::NfcHardwareState::Unsupported => NfcState::Unsupported,
        }
    }
    #[cfg(target_os = "ios")]
    {
        if mobile::ios::nfc::available() {
            NfcState::Enabled
        } else {
            NfcState::Unsupported
        }
    }
}

/// Human-readable, actionable error copy for NFC DNIe operations.
pub(crate) fn error_message(err: NfcDnieError, es: bool) -> String {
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
            "Se perdió la conexión NFC con el DNIe. Mantén la tarjeta inmóvil unos segundos e inténtalo de nuevo.",
            "Lost NFC contact with the DNIe. Hold the card steady for a few seconds and try again.",
        )
        .to_owned(),
        NfcDnieError::CanIncorrect => tr(
            es,
            "El CAN de 6 dígitos del DNIe no es correcto (esquina inferior derecha del anverso).",
            "The 6-digit DNIe CAN is incorrect (printed on the bottom-right of the front).",
        )
        .to_owned(),
        NfcDnieError::PinIncorrect { retries_left: Some(1) } => tr(
            es,
            "PIN del DNIe incorrecto. ¡Solo queda 1 intento antes de bloquear el DNIe!",
            "Incorrect DNIe PIN. Only 1 attempt remaining before the DNIe locks!",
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
            "PIN del DNIe incorrecto. Compruébalo e inténtalo de nuevo.",
            "Incorrect DNIe PIN. Check it and try again.",
        )
        .to_owned(),
        NfcDnieError::PinLocked => tr(
            es,
            "El PIN del DNIe está bloqueado (0 intentos). Desbloquéalo con tu PUK o en un Punto de Actualización del DNIe.",
            "The DNIe PIN is locked (0 attempts left). Unblock it with your PUK or at a DNIe update kiosk.",
        )
        .to_owned(),
        NfcDnieError::NoCertificates => tr(
            es,
            "No se encontraron certificados de firma en el DNIe.",
            "No signing certificates were found on the tapped DNIe.",
        )
        .to_owned(),
        NfcDnieError::SigningFailed | _ => tr(
            es,
            "No se pudo completar la operación con el DNIe NFC.",
            "Could not complete the operation with the contactless DNIe.",
        )
        .to_owned(),
    }
}

/// First-class Step 2 certificate source card for contactless Spanish DNIe 3.0 / 4.0 over NFC.
#[component]
pub(crate) fn NfcDnieSelector(
    es: bool,
    busy: bool,
    selected: Option<NfcDnieSelection>,
    on_select: EventHandler<NfcDnieSelection>,
) -> Element {
    let mut expanded = use_signal(|| selected.is_some());
    let mut can_input = use_signal(String::new);
    let mut certs = use_signal(Vec::<NfcDnieCertificate>::new);
    let mut working = use_signal(|| false);
    let mut message = use_signal(|| None::<String>);
    let state = nfc_state();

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
        let can_keep = SecretString::from(can_val.expose_secret().to_owned());
        working.set(true);
        message.set(Some(
            tr(
                es,
                "Acerca tu DNIe a la parte trasera del teléfono y mantenlo inmóvil…",
                "Hold your DNIe flat against the back of your phone and keep it steady…",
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
                    if let Some(cert) = found.get(default_i).cloned() {
                        on_select.call(NfcDnieSelection {
                            cert,
                            can: can_keep,
                        });
                    }
                    certs.set(found);
                    message.set(None);
                }
                Err(err) => {
                    message.set(Some(error_message(err, es)));
                }
            }
            working.set(false);
        });
    };

    let can_valid = validate_can(&can_input.read()).is_ok();
    let badge = match state {
        NfcState::Enabled if selected.is_some() => {
            (tr(es, "Seleccionado", "Selected"), BadgeVariant::Success)
        }
        NfcState::Enabled => (tr(es, "NFC listo", "NFC ready"), BadgeVariant::Secondary),
        NfcState::Disabled => (tr(es, "NFC desactivado", "NFC off"), BadgeVariant::Warning),
        NfcState::Unsupported => (tr(es, "Sin NFC", "No NFC"), BadgeVariant::Outline),
    };
    #[cfg(target_os = "android")]
    let open_nfc_settings_btn = rsx! {
        Button {
            variant: ButtonVariant::Primary,
            size: ButtonSize::Small,
            onclick: move |_| crate::android::nfc::open_settings(),
            {tr(es, "Abrir ajustes de NFC", "Open NFC settings")}
        }
    };
    #[cfg(not(target_os = "android"))]
    let open_nfc_settings_btn = VNode::empty();

    rsx! {
        div { class: "stack",
            Button {
                class: "provider-row",
                disabled: busy || working(),
                onclick: move |_| expanded.toggle(),
                ui::Item {
                    icon: ui::Icon::Certificate,
                    label: tr(es, "DNIe 3.0 / 4.0 (NFC sin contacto)", "Spanish DNIe 3.0 / 4.0 (NFC)").to_owned(),
                    description: tr(
                        es,
                        "Firma acercando tu DNIe al teléfono (requiere CAN de 6 dígitos y PIN)",
                        "Sign by tapping your DNIe on your phone (requires 6-digit CAN and PIN)",
                    ).to_owned(),
                }
                Badge { variant: badge.1, "{badge.0}" }
            }
            if expanded() {
                div { class: "stack",
                    match state {
                        NfcState::Disabled => rsx! {
                            Alert { variant: AlertVariant::Warning,
                                div { class: "stack",
                                    p {
                                        {tr(
                                            es,
                                            "El NFC está desactivado en los ajustes del teléfono. Actívalo para leer tu DNIe sin contacto.",
                                            "NFC is currently turned off in your phone settings. Enable it to read your contactless DNIe.",
                                        )}
                                    }
                                    {open_nfc_settings_btn}
                                }
                            }
                        },
                        NfcState::Unsupported => rsx! {
                            Alert { variant: AlertVariant::Info,
                                {tr(
                                    es,
                                    "Este dispositivo no dispone de lector NFC ISO 7816 (o estás en un simulador).",
                                    "This device does not have an ISO 7816 NFC reader (or is running in a simulator).",
                                )}
                            }
                        },
                        NfcState::Enabled => rsx! {
                            Alert { variant: AlertVariant::Info,
                                {tr(
                                    es,
                                    "Cómo usar el DNIe: introduce el código CAN de 6 dígitos impreso en la esquina inferior derecha del anverso del DNIe y acerca la tarjeta a la antena NFC (parte trasera superior del teléfono).",
                                    "How to use DNIe: enter the 6-digit CAN printed on the bottom-right of the front of your DNIe, then hold the card flat against the top-back of your phone.",
                                )}
                            }
                            label { class: "field-label",
                                {tr(es, "CAN del DNIe (6 dígitos)", "DNIe 6-digit CAN")}
                                Input {
                                    r#type: "text",
                                    inputmode: "numeric",
                                    maxlength: "6",
                                    autocomplete: "off",
                                    placeholder: "123456",
                                    value: can_input(),
                                    disabled: busy || working(),
                                    oninput: move |event: FormEvent| {
                                        let digits: String = event
                                            .value()
                                            .chars()
                                            .filter(char::is_ascii_digit)
                                            .take(6)
                                            .collect();
                                        can_input.set(digits);
                                    },
                                }
                            }
                            Button {
                                variant: ButtonVariant::Primary,
                                disabled: busy || working() || !can_valid,
                                onclick: read_card,
                                if working() {
                                    {tr(es, "Esperando DNIe en NFC…", "Waiting for DNIe tap…")}
                                } else {
                                    {tr(es, "Leer certificados del DNIe por NFC", "Tap DNIe to read certificates")}
                                }
                            }
                            if !certs.read().is_empty() {
                                label { class: "field-label",
                                    {tr(es, "Certificado del DNIe", "DNIe certificate")}
                                    select {
                                        class: "dx-input",
                                        disabled: busy || working(),
                                        onchange: move |event: FormEvent| {
                                            if let Ok(idx) = event.value().parse::<usize>() {
                                                if let (Some(cert), Ok(can)) = (
                                                    certs.peek().get(idx).cloned(),
                                                    validate_can(&can_input.peek()),
                                                ) {
                                                    on_select.call(NfcDnieSelection { cert, can });
                                                }
                                            }
                                        },
                                        for (idx, cert) in certs.read().iter().enumerate() {
                                            option {
                                                key: "nfc-cert-{idx}",
                                                value: "{idx}",
                                                selected: selected.as_ref().is_some_and(|s| s.cert.cert_sha256 == cert.cert_sha256),
                                                {format!(
                                                    "{} — {}",
                                                    mobile::nfc_dnie::holder_display(cert),
                                                    mobile::nfc_dnie::summary_line(cert, es),
                                                )}
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(ref sel) = selected {
                                if let Some(left) = sel.cert.pin_retries_left {
                                    p { class: "supporting-text",
                                        if es { "Intentos de PIN restantes en la tarjeta: {left}" }
                                        else { "PIN attempts remaining on card: {left}" }
                                    }
                                }
                            }
                        },
                    }
                    if let Some(msg) = message.read().as_ref() {
                        Alert { variant: AlertVariant::Info, "{msg}" }
                    }
                }
            }
        }
    }
}

/// Controlled DNIe PIN entry widget rendered on Step 4 (Review) and Browser Signing
/// so PIN visual dots always clear cleanly on retry without stale DOM state.
#[component]
pub(crate) fn NfcDniePinInput(
    es: bool,
    busy: bool,
    retries_left: Option<u8>,
    mut pin: Signal<String>,
    pin_generation: u64,
) -> Element {
    rsx! {
        div { class: "stack",
            if let Some(left) = retries_left {
                Alert {
                    variant: if left <= 1 { AlertVariant::Destructive } else if left == 2 { AlertVariant::Warning } else { AlertVariant::Info },
                    if left == 0 {
                        {tr(es, "PIN del DNIe bloqueado (0 intentos).", "DNIe PIN blocked (0 attempts left).")}
                    } else if left == 1 {
                        {tr(es, "¡Atención! Solo queda 1 intento de PIN antes de bloquear el DNIe.", "Warning: Only 1 PIN attempt left before the DNIe locks.")}
                    } else if es {
                        "Intentos de PIN restantes: {left}"
                    } else {
                        "PIN attempts remaining: {left}"
                    }
                }
            }
            label { class: "field-label",
                {tr(es, "PIN del DNIe (se pedirá acercar la tarjeta tras pulsar Firmar)", "DNIe PIN (you will tap the card after pressing Sign)")}
                for gen in [pin_generation] {
                    Input {
                        key: "nfc-pin-{gen}",
                        r#type: "password",
                        autocomplete: "off",
                        maxlength: "64",
                        value: pin(),
                        disabled: busy,
                        oninput: move |event: FormEvent| pin.set(event.value()),
                    }
                }
            }
        }
    }
}
