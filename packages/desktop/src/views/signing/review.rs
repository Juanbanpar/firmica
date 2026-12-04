use super::tr;
use dioxus::prelude::*;
use firmica_core::signing::SigningReview;
use firmica_signing::{
    format::{Format, XmlMode},
    SignatureAlgorithm,
};
use ui::{algorithm_name, hex_lower as hex, Button, ButtonVariant, Card};

#[derive(Clone, PartialEq)]
pub(super) struct Details {
    name: String,
    size: usize,
    hash: String,
    source: &'static str,
    subject: String,
    issuer: String,
    serial: String,
    fingerprint: String,
    start: String,
    end: String,
    chosen_algorithm: SignatureAlgorithm,
    format: Format,
    pdf_preview: Option<std::sync::Arc<[u8]>>,
}

impl Details {
    pub(super) fn from_review(review: &SigningReview, source: &'static str) -> Self {
        let certificate = review.certificate();
        Self {
            name: review.document_name().to_owned(),
            size: review.document_size(),
            hash: hex(review.document_hash()),
            source,
            subject: certificate.subject().to_owned(),
            issuer: certificate.issuer().to_owned(),
            serial: hex(certificate.serial()),
            fingerprint: hex(certificate.fingerprint()),
            start: date(certificate.not_before()),
            end: date(certificate.not_after()),
            chosen_algorithm: review.algorithm(),
            format: review.format().clone(),
            pdf_preview: review.pdf_preview(),
        }
    }
}

#[component]
pub(super) fn Review(
    details: Details,
    spanish: bool,
    external: bool,
    busy: bool,
    mut acknowledged: Signal<bool>,
    on_sign: EventHandler<MouseEvent>,
    on_cancel: EventHandler<MouseEvent>,
) -> Element {
    let Details {
        name,
        size,
        hash,
        source,
        subject,
        issuer,
        serial,
        fingerprint,
        start,
        end,
        chosen_algorithm,
        format,
        pdf_preview,
    } = details;
    let mut preview_ready = use_signal(|| pdf_preview.is_none());
    rsx! {
        Card { aria_label: tr(spanish, "Revisión de firma", "Signing review"),
            h2 { {tr(spanish, "Revisa tu firma", "Review your signature")} }
            dl { class: "details",
                dt { {tr(spanish, "Documento", "Document")} } dd { id: "sign-document-name", "{name}" }
                dt { {tr(spanish, "Titular del certificado", "Certificate holder")} } dd { id: "sign-subject", "{subject}" }
                dt { {tr(spanish, "Emisor", "Issuer")} } dd { "{issuer}" }
                dt { {tr(spanish, "Origen del certificado", "Certificate source")} } dd { id: "sign-review-source", "{source}" }
                dt { {tr(spanish, "Formato", "Format")} } dd { id: "sign-review-format", "{format.label()}" }
                if let Format::Pades(options) = &format {
                    dt { {tr(spanish, "Apariencia", "Appearance")} }
                    dd { id: "sign-review-appearance",
                        if let Some(appearance) = &options.appearance {
                            {tr(spanish, "Página", "Page")} " {appearance.page}"
                        } else { {tr(spanish, "Invisible", "Invisible")} }
                    }
                }
            }
            if let Format::Pades(options) = &format {
                if let (Some(bytes), Some(appearance)) = (pdf_preview, &options.appearance) {
                    ui::ReviewAppearance { bytes, page: appearance.page, es: spanish,
                        on_ready: move |ready| preview_ready.set(ready)
                    }
                }
            }
            details { class: "signing-options review-technical",
                summary { {tr(spanish, "Detalles técnicos", "Technical details")} }
                dl { class: "details",
                    dt { {tr(spanish, "Tamaño", "Size")} } dd { "{size} bytes" }
                    dt { "SHA-256" } dd { id: "sign-document-hash", class: "technical-value", "{hash}" }
                    dt { {tr(spanish, "Número de serie", "Serial number")} } dd { class: "technical-value", "{serial}" }
                    dt { {tr(spanish, "Huella SHA-256", "SHA-256 fingerprint")} } dd { id: "sign-fingerprint", class: "technical-value", "{fingerprint}" }
                    dt { {tr(spanish, "Válido desde", "Valid from")} } dd { "{start}" }
                    dt { {tr(spanish, "Válido hasta", "Valid until")} } dd { "{end}" }
                    dt { {tr(spanish, "Algoritmo", "Algorithm")} } dd { {algorithm_name(chosen_algorithm)} }
                }
            }
            if format == Format::Xades(XmlMode::Enveloped) {
                p { class: "supporting-text", {tr(spanish, "Se firma el XML canónico; los comentarios no quedan firmados.", "The signature covers canonical XML; comments are not signed.")} }
            }
            p { id: "sign-unchecked", role: "alert",
                {tr(spanish,
                    "Las restricciones locales permiten firmar. No se han comprobado la firma del certificado, la cadena de confianza, la revocación ni la cualificación legal. Los nombres anteriores son declaraciones del certificado sin autenticar.",
                    "Local constraints permit signing. The certificate signature, trust chain, revocation and legal qualification have not been checked. The names above are unauthenticated certificate claims.")}
            }
            ui::CheckField { id: "sign-acknowledge".to_owned(), checked: acknowledged(), disabled: busy || !preview_ready(),
                on_change: move |checked| acknowledged.set(checked),
                {tr(spanish, "Autorizo la firma de este documento con este certificado y acepto las comprobaciones pendientes indicadas.", "I authorize signing this document with this certificate and accept the unchecked items shown above.")}
            }
            div { class: "actions",
                Button { variant: ButtonVariant::Primary, id: "sign-save", disabled: busy || !preview_ready() || !acknowledged(),
                    onclick: move |event| on_sign.call(event), if external { {tr(spanish, "Firmar y enviar al navegador", "Sign and send to browser")} }
                    else { {tr(spanish, "Firmar y guardar…", "Sign and save…")} }
                }
                Button { id: "sign-cancel", disabled: busy, onclick: move |event| on_cancel.call(event), {tr(spanish, "Cancelar", "Cancel")} }
            }
            if !external {
                p { class: "supporting-text", {tr(spanish, "Elige un nombre nuevo: no se reemplazan archivos existentes.", "Choose a new filename: existing files are not replaced.")} }
            }
        }
    }
}

pub(in crate::views) fn date(time: std::time::SystemTime) -> String {
    der::DateTime::from_system_time(time)
        .expect("assessed X.509 time")
        .to_string()
}
