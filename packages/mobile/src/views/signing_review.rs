use dioxus::prelude::*;
pub(super) use firmica_core::signing::template_fields_from_der;
use firmica_core::signing::SigningReview;
use firmica_signing::{
    format::{Format, SignOperation, SignaturePolicy},
    SignatureAlgorithm,
};
use ui::{
    algorithm_name, appearance_summary, format_bytes, hex_upper as hex, tr, Alert, AlertVariant,
    Collapsible,
};

fn format_policy_label(policy: &SignaturePolicy, es: bool) -> String {
    if let Some(desc) = policy.description.as_deref() {
        return desc.to_owned();
    }
    let id = policy.identifier.as_str();
    match id.strip_prefix("urn:oid:").unwrap_or(id) {
        "2.16.724.1.3.1.1.2.1.9" => tr(
            es,
            "Política de Firma AGE v1.9",
            "Spanish AGE Signature Policy v1.9",
        )
        .to_owned(),
        "2.16.724.1.3.1.1.2.1.8" => tr(
            es,
            "Política de Firma AGE v1.8",
            "Spanish AGE Signature Policy v1.8",
        )
        .to_owned(),
        _ => id.to_owned(),
    }
}

fn format_policy_and_roles(
    format: &Format,
) -> (Option<&SignaturePolicy>, &[String], SignOperation) {
    let operation = match format {
        Format::Cades(opts) => opts.operation,
        Format::Xades(opts) => opts.operation,
        Format::Pades(_) | Format::Asic(_) | Format::Jades(_) | _ => SignOperation::Sign,
    };
    (format.policy(), format.claimed_roles(), operation)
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
    pdf_document: Option<std::sync::Arc<[u8]>>,
    pdf_password: Option<String>,
}

impl From<&SigningReview> for ReviewDetails {
    fn from(review: &SigningReview) -> Self {
        let cert = review.certificate();
        let pdf_preview = review.pdf_preview();
        let pdf_document = (pdf_preview.is_none() && matches!(review.format(), Format::Pades(_)))
            .then(|| std::sync::Arc::from(review.document_bytes()));
        let pdf_password = review
            .pdf_password()
            .map(|pw| secrecy::ExposeSecret::expose_secret(pw).to_owned());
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
            pdf_preview,
            pdf_document,
            pdf_password,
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
                if let Some(summary) = appearance_summary(&review.format, es) {
                    "{summary}"
                } else {
                    {review.format.label()}
                }
            }
            {
                let (policy, roles, op) = format_policy_and_roles(&review.format);
                rsx! {
                    if op != SignOperation::Sign {
                        dt { {tr(es, "Operación", "Operation")} }
                        dd {
                            match op {
                                SignOperation::Cosign => tr(es, "Cofirma", "Co-signature"),
                                SignOperation::Countersign => tr(es, "Contrafirma", "Countersignature"),
                                SignOperation::Sign => "",
                            }
                        }
                    }
                    if let Some(policy) = policy {
                        dt { {tr(es, "Política de firma", "Signature policy")} }
                        dd { class: "wrap-value", "{format_policy_label(policy, es)}" }
                    }
                    if !roles.is_empty() {
                        dt { {tr(es, "Rol declarado", "Claimed role")} }
                        dd { class: "wrap-value", "{roles.join(\", \")}" }
                    }
                }
            }
            if let Format::Pades(options) = &review.format {
                if let Some(reason) = &options.reason {
                    dt { {tr(es, "Motivo", "Reason")} }
                    dd { class: "wrap-value", "{reason}" }
                }
                if let Some(location) = &options.location {
                    dt { {tr(es, "Ubicación", "Location")} }
                    dd { class: "wrap-value", "{location}" }
                }
                if let Some(contact_info) = &options.contact_info {
                    dt { {tr(es, "Contacto", "Contact")} }
                    dd { class: "wrap-value", "{contact_info}" }
                }
            }
        }
        if let Format::Pades(options) = &review.format {
            if let (Some(bytes), Some(appearance)) = (review.pdf_preview, &options.appearance) {
                ui::ReviewAppearance {
                    bytes,
                    pages: appearance.page_numbers(),
                    es,
                    password: review.pdf_password.clone(),
                    document_name: Some(review.document.clone()),
                    on_ready: move |ready| {
                        if let Some(handler) = on_preview {
                            handler.call(ready);
                        }
                    }
                }
            } else if let Some(doc_bytes) = review.pdf_document {
                Collapsible {
                    title: tr(es, "Vista previa del documento PDF", "Preview PDF document").to_owned(),
                    ui::PdfDocumentViewer {
                        bytes: doc_bytes,
                        document_name: review.document.clone(),
                        es,
                        password: review.pdf_password.clone(),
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
