use dioxus::prelude::*;
use firmica_core::signing::SigningReview;
use firmica_signing::{
    format::{Format, TemplateFields},
    SignatureAlgorithm,
};
use ui::{algorithm_name, format_bytes, hex_upper as hex, tr, Alert, AlertVariant, Collapsible};

/// Extract template display fields from a DER-encoded X.509 certificate for live placement preview.
pub(super) fn template_fields_from_der(der: &[u8]) -> Option<TemplateFields> {
    use x509_cert::der::{
        asn1::{ObjectIdentifier, PrintableStringRef, UintRef, Utf8StringRef},
        Decode, Encode,
    };
    let cert = x509_cert::Certificate::from_der(der).ok()?;
    let tbs = &cert.tbs_certificate;
    let rdn = |name: &x509_cert::name::Name, oid: &str| -> Option<String> {
        let target = ObjectIdentifier::new_unwrap(oid);
        for field in name
            .0
            .iter()
            .flat_map(|rdn| rdn.0.iter())
            .filter(|field| field.oid == target)
        {
            let value = field
                .value
                .decode_as::<Utf8StringRef<'_>>()
                .map(|t| t.as_str())
                .or_else(|_| {
                    field
                        .value
                        .decode_as::<PrintableStringRef<'_>>()
                        .map(|t| t.as_str())
                });
            if let Ok(text) = value {
                let cleaned = text.split_whitespace().collect::<Vec<_>>().join(" ");
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
        }
        None
    };
    let display =
        |name: &x509_cert::name::Name| rdn(name, "2.5.4.3").or_else(|| rdn(name, "2.5.4.10"));
    let cert_serial = tbs
        .serial_number
        .to_der()
        .ok()
        .and_then(|bytes| UintRef::from_der(&bytes).ok().map(|u| hex(u.as_bytes())));
    Some(TemplateFields {
        subject_cn: display(&tbs.subject),
        issuer_cn: display(&tbs.issuer),
        subject_o: rdn(&tbs.subject, "2.5.4.10"),
        given_name: rdn(&tbs.subject, "2.5.4.42"),
        surname: rdn(&tbs.subject, "2.5.4.4"),
        subject_serial: rdn(&tbs.subject, "2.5.4.5"),
        cert_serial: cert_serial.filter(|s| !s.is_empty()),
    })
}

#[derive(Clone, PartialEq)]
pub(super) struct ReviewDetails {
    document: String,
    size: usize,
    hash: String,
    holder: String,
    issuer_display: String,
    subject: String,
    issuer: String,
    fingerprint: String,
    format: Format,
    algorithm: SignatureAlgorithm,
    pdf_preview: Option<std::sync::Arc<[u8]>>,
}

impl From<&SigningReview> for ReviewDetails {
    fn from(review: &SigningReview) -> Self {
        let cert = review.certificate();
        Self {
            document: review.document_name().to_owned(),
            size: review.document_size(),
            hash: hex(review.document_hash()),
            holder: cert.subject_name().unwrap_or(cert.subject()).to_owned(),
            issuer_display: cert.issuer_name().unwrap_or(cert.issuer()).to_owned(),
            subject: cert.subject().to_string(),
            issuer: cert.issuer().to_string(),
            fingerprint: hex(cert.fingerprint()),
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
        h2 { {tr(es, "Revisa y autoriza la firma", "Review and authorize signing")} }
        dl { class: "details",
            dt { {tr(es, "Documento", "Document")} }
            dd { class: "wrap-value", "{review.document} · {format_bytes(review.size)}" }
            dt { {tr(es, "Certificado", "Certificate")} }
            dd { class: "wrap-value", "{review.holder}" }
            dt { {tr(es, "Emisor", "Issuer")} }
            dd { class: "wrap-value", "{review.issuer_display}" }
            if let Some(source) = source {
                dt { {tr(es, "Origen", "Source")} }
                dd { "{source}" }
            }
            dt { {tr(es, "Firma", "Signature")} }
            dd {
                if let Format::Pades(options) = &review.format {
                    if let Some(appearance) = &options.appearance {
                        {
                            let pages = appearance.page_numbers();
                            let count = appearance.placements.len();
                            if pages.len() == 1 && count == 1 {
                                format!("{} {}", tr(es, "Página", "Page"), pages[0])
                            } else if pages.len() == 1 {
                                format!(
                                    "{} {} ({count} {})",
                                    tr(es, "Página", "Page"),
                                    pages[0],
                                    tr(es, "marcas", "marks")
                                )
                            } else {
                                format!(
                                    "{} {} ({count} {})",
                                    pages.len(),
                                    tr(es, "páginas", "pages"),
                                    tr(es, "marcas", "marks")
                                )
                            }
                        }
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
                ui::ReviewAppearance {
                    bytes,
                    pages: appearance.page_numbers(),
                    es,
                    on_ready: move |ready| {
                        if let Some(handler) = on_preview {
                            handler.call(ready);
                        }
                    }
                }
            }
        }
        Collapsible { title: tr(es, "Detalles técnicos", "Technical details").to_owned(), class: "review-technical".to_owned(),
            dl { class: "details",
                dt { {tr(es, "Titular (DN)", "Subject (DN)")} }
                dd { class: "wrap-value", "{review.subject}" }
                dt { {tr(es, "Emisor (DN)", "Issuer (DN)")} }
                dd { class: "wrap-value", "{review.issuer}" }
                dt { {tr(es, "Tamaño exacto", "Exact size")} }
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
        Alert { variant: AlertVariant::Warning,
            {tr(es,
                "Comprobación local superada. La cadena de confianza, la revocación y la cualificación legal no se verifican aquí.",
                "Local checks passed. Chain trust, revocation and legal qualification are not checked here.")}
        }
    }
}
