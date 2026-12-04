use super::tr;
use dioxus::prelude::*;
use firmica_core::signing::SigningReview;
use firmica_signing::{
    format::{Format, XmlMode},
    SignatureAlgorithm,
};
use ui::{
    algorithm_name, format_bytes, hex_lower as hex, Alert, AlertVariant, Button, ButtonVariant,
    Card, Collapsible,
};

#[derive(Clone, PartialEq)]
pub(super) struct Details {
    name: String,
    size: usize,
    hash: String,
    source: &'static str,
    holder: String,
    issuer_display: String,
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
            holder: certificate
                .subject_name()
                .unwrap_or(certificate.subject())
                .to_owned(),
            issuer_display: certificate
                .issuer_name()
                .unwrap_or(certificate.issuer())
                .to_owned(),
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
        holder,
        issuer_display,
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
            h2 { {tr(spanish, "Revisa y autoriza la firma", "Review and authorize signing")} }
            dl { class: "details",
                dt { {tr(spanish, "Documento", "Document")} }
                dd { id: "sign-document-name", "{name} · {format_bytes(size)}" }
                dt { {tr(spanish, "Certificado", "Certificate")} }
                dd { id: "sign-subject", "{holder}" }
                dt { {tr(spanish, "Emisor", "Issuer")} }
                dd { "{issuer_display}" }
                dt { {tr(spanish, "Origen", "Source")} }
                dd { id: "sign-review-source", "{source}" }
                dt { {tr(spanish, "Formato", "Format")} }
                dd { id: "sign-review-format", "{format.label()}" }
                if let Format::Pades(options) = &format {
                    dt { {tr(spanish, "Marca visible", "Visible mark")} }
                    dd { id: "sign-review-appearance",
                        if let Some(appearance) = &options.appearance {
                            {
                                let pages = appearance.page_numbers();
                                let count = appearance.placements.len();
                                if pages.len() == 1 && count == 1 {
                                    format!("{} {}", tr(spanish, "Página", "Page"), pages[0])
                                } else if pages.len() == 1 {
                                    format!(
                                        "{} {} ({count} {})",
                                        tr(spanish, "Página", "Page"),
                                        pages[0],
                                        tr(spanish, "marcas", "marks")
                                    )
                                } else {
                                    format!(
                                        "{} {} ({count} {})",
                                        pages.len(),
                                        tr(spanish, "páginas", "pages"),
                                        tr(spanish, "marcas", "marks")
                                    )
                                }
                            }
                        } else {
                            {tr(spanish, "Invisible", "Invisible")}
                        }
                    }
                }
            }
            if let Format::Pades(options) = &format {
                if let (Some(bytes), Some(appearance)) = (pdf_preview, &options.appearance) {
                    ui::ReviewAppearance {
                        bytes,
                        pages: appearance.page_numbers(),
                        es: spanish,
                        on_ready: move |ready| preview_ready.set(ready),
                    }
                }
            }
            Collapsible { title: tr(spanish, "Detalles técnicos", "Technical details").to_owned(), class: "review-technical".to_owned(),
                dl { class: "details",
                    dt { {tr(spanish, "Titular (DN)", "Subject (DN)")} } dd { "{subject}" }
                    dt { {tr(spanish, "Emisor (DN)", "Issuer (DN)")} } dd { "{issuer}" }
                    dt { {tr(spanish, "Tamaño exacto", "Exact size")} } dd { "{size} bytes" }
                    dt { "SHA-256" } dd { id: "sign-document-hash", class: "technical-value", "{hash}" }
                    dt { {tr(spanish, "Número de serie", "Serial number")} } dd { class: "technical-value", "{serial}" }
                    dt { {tr(spanish, "Huella SHA-256", "SHA-256 fingerprint")} } dd { id: "sign-fingerprint", class: "technical-value", "{fingerprint}" }
                    dt { {tr(spanish, "Validez", "Validity")} } dd { "{start} – {end}" }
                    dt { {tr(spanish, "Algoritmo", "Algorithm")} } dd { {algorithm_name(chosen_algorithm)} }
                }
            }
            if format == Format::Xades(XmlMode::Enveloped) {
                p { class: "supporting-text", {tr(spanish, "Se firma el XML canónico; los comentarios no se incluyen.", "Canonical XML is signed; comments are excluded.")} }
            }
            Alert { id: "sign-unchecked".to_owned(), variant: AlertVariant::Warning,
                {tr(spanish,
                    "Comprobación local superada. La cadena de confianza, la revocación y la cualificación legal no se verifican aquí; los datos anteriores proceden del propio certificado.",
                    "Local checks passed. Trust chain, revocation and legal qualification are not verified here; the identity details above come from the certificate itself.")}
            }
            ui::CheckField { id: "sign-acknowledge".to_owned(), checked: acknowledged(), disabled: busy || !preview_ready(),
                on_change: move |checked| acknowledged.set(checked),
                {tr(spanish, "Confirmo que quiero firmar este documento con este certificado.", "I authorize signing this document with this certificate.")}
            }
            div { class: "actions",
                Button { variant: ButtonVariant::Primary, id: "sign-save", disabled: busy || !preview_ready() || !acknowledged(),
                    onclick: move |event| on_sign.call(event),
                    if external { {tr(spanish, "Firmar y enviar", "Sign and send")} }
                    else { {tr(spanish, "Firmar y guardar…", "Sign and save…")} }
                }
                Button { id: "sign-cancel", disabled: busy, onclick: move |event| on_cancel.call(event),
                    {tr(spanish, "Cancelar", "Cancel")}
                }
            }
        }
    }
}

pub(in crate::views) fn date(time: std::time::SystemTime) -> String {
    der::DateTime::from_system_time(time)
        .expect("assessed X.509 time")
        .to_string()
}

pub(super) fn short_date(time: std::time::SystemTime, spanish: bool) -> String {
    let dt = der::DateTime::from_system_time(time).expect("assessed X.509 time");
    if spanish {
        format!("{:02}/{:02}/{:04}", dt.day(), dt.month(), dt.year())
    } else {
        format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day())
    }
}
