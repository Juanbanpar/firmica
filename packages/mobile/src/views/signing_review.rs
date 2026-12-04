use dioxus::prelude::*;
use firmica_core::signing::SigningReview;
use firmica_signing::{format::Format, SignatureAlgorithm};
use ui::{algorithm_name, hex_upper as hex, tr};

#[derive(Clone, PartialEq)]
pub(super) struct ReviewDetails {
    document: String,
    size: usize,
    hash: String,
    subject: String,
    issuer: String,
    fingerprint: String,
    format: Format,
    algorithm: SignatureAlgorithm,
    pdf_preview: Option<std::sync::Arc<[u8]>>,
}

impl From<&SigningReview> for ReviewDetails {
    fn from(review: &SigningReview) -> Self {
        Self {
            document: review.document_name().to_owned(),
            size: review.document_size(),
            hash: hex(review.document_hash()),
            subject: review.certificate().subject().to_string(),
            issuer: review.certificate().issuer().to_string(),
            fingerprint: hex(review.certificate().fingerprint()),
            format: review.format().clone(),
            algorithm: review.algorithm(),
            pdf_preview: review.pdf_preview(),
        }
    }
}

#[component]
pub(super) fn ReviewSummary(
    review: ReviewDetails,
    source: Option<&'static str>,
    es: bool,
    on_preview: Option<EventHandler<bool>>,
) -> Element {
    rsx! {
        h2 { {tr(es, "Revisa tu firma", "Review your signature")} }
        dl { class: "details",
            dt { {tr(es, "Documento", "Document")} }
            dd { class: "wrap-value", "{review.document}" }
            dt { {tr(es, "Titular del certificado", "Certificate holder")} }
            dd { class: "wrap-value", "{review.subject}" }
            dt { {tr(es, "Emisor", "Issuer")} }
            dd { class: "wrap-value", "{review.issuer}" }
            if let Some(source) = source {
                dt { {tr(es, "Origen", "Source")} }
                dd { "{source}" }
            }
            dt { {tr(es, "Firma", "Signature")} }
            dd {
                if let Format::Pades(options) = &review.format {
                    if let Some(appearance) = &options.appearance {
                        {tr(es, "Visible en la página", "Visible on page")} " {appearance.page}"
                    } else {
                        {tr(es, "Invisible en el PDF", "Invisible on the PDF")}
                    }
                } else {
                    {review.format.label()}
                }
            }
        }
        if let Format::Pades(options) = &review.format {
            if let (Some(bytes), Some(appearance)) = (review.pdf_preview, &options.appearance) {
                ui::ReviewAppearance { bytes, page: appearance.page, es,
                    on_ready: move |ready| { if let Some(handler) = on_preview { handler.call(ready); } }
                }
            }
        }
        details { class: "signing-options review-technical",
            summary { {tr(es, "Detalles técnicos", "Technical details")} }
            dl { class: "details",
                dt { {tr(es, "Tamaño", "Size")} }
                dd { "{review.size} bytes" }
                dt { "SHA-256" }
                dd { class: "technical-value", "{review.hash}" }
                dt { {tr(es, "Huella del certificado", "Certificate fingerprint")} }
                dd { class: "technical-value", "{review.fingerprint}" }
                dt { {tr(es, "Formato", "Format")} }
                dd { {review.format.label()} }
                dt { {tr(es, "Algoritmo", "Algorithm")} }
                dd { {algorithm_name(review.algorithm)} }
            }
        }
        p { class: "review-scope",
            {tr(es, "La revisión comprueba las restricciones locales. La aplicación no comprueba la cadena de confianza, la revocación ni la cualificación legal.",
                "Review checks local certificate restrictions. The app does not check chain trust, revocation, or legal qualification.")}
        }
    }
}
