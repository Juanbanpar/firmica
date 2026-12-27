use super::tr;
use dioxus::prelude::*;
use firmica_core::preferences::SignatureLevel;
use firmica_core::signing::SigningReview;
use firmica_signing::{
    format::{
        CountersignTarget, Format, PolicyDigestAlgorithm, SignOperation, SignaturePolicy,
        SignatureProductionPlace, XmlMode,
    },
    DigestAlgorithm, SignatureAlgorithm,
};
use ui::{
    algorithm_name, appearance_summary, format_bytes, hex_lower as hex, Alert, AlertVariant,
    AppIcon, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant, Card, Collapsible, Icon,
};

#[derive(Clone, PartialEq)]
pub(super) struct DocumentDetails {
    name: String,
    size: usize,
    hash: String,
    format: Format,
    pdf_preview: Option<std::sync::Arc<[u8]>>,
    pdf_document: Option<std::sync::Arc<[u8]>>,
    pdf_password: Option<String>,
}

#[derive(Clone, PartialEq)]
pub(super) struct Details {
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
    signature_level: SignatureLevel,
    bundled_asice_count: Option<usize>,
    tsa_url: Option<String>,
    tsa_digest: DigestAlgorithm,
    proxy_url: Option<String>,
    remote_csc: Option<(String, String)>,
    documents: Vec<DocumentDetails>,
}

impl Details {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_reviews(
        reviews: &[SigningReview],
        source: &'static str,
        signature_level: SignatureLevel,
        bundled_asice_count: Option<usize>,
        tsa_url: Option<&str>,
        tsa_digest: DigestAlgorithm,
        proxy_url: Option<String>,
        remote_csc: Option<(String, String)>,
    ) -> Self {
        let first = reviews.first().expect("non-empty review batch");
        let certificate = first.certificate();
        let documents = reviews
            .iter()
            .map(|review| {
                let pdf_preview = review.pdf_preview();
                let pdf_document = (pdf_preview.is_none()
                    && matches!(review.format(), Format::Pades(_)))
                .then(|| std::sync::Arc::from(review.document_bytes()));
                let pdf_password = review
                    .pdf_password()
                    .map(|pw| secrecy::ExposeSecret::expose_secret(pw).to_owned());
                DocumentDetails {
                    name: review.document_name().to_owned(),
                    size: review.document_size(),
                    hash: hex(review.document_hash()),
                    format: review.format().clone(),
                    pdf_preview,
                    pdf_document,
                    pdf_password,
                }
            })
            .collect();
        Self {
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
            chosen_algorithm: first.algorithm(),
            signature_level,
            bundled_asice_count,
            tsa_url: tsa_url.map(ToOwned::to_owned),
            tsa_digest,
            proxy_url,
            remote_csc,
            documents,
        }
    }
}

#[component]
pub(super) fn Review(
    details: Details,
    spanish: bool,
    external: bool,
    #[props(default)] save_browser_copy: bool,
    busy: bool,
    mut acknowledged: Signal<bool>,
    on_sign: EventHandler<MouseEvent>,
    on_cancel: EventHandler<MouseEvent>,
) -> Element {
    let Details {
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
        signature_level,
        bundled_asice_count,
        tsa_url,
        tsa_digest,
        proxy_url,
        remote_csc,
        documents,
    } = details;
    let tsa_digest_label = match tsa_digest {
        DigestAlgorithm::Sha1 => "SHA-1",
        DigestAlgorithm::Sha224 => "SHA-224",
        DigestAlgorithm::Sha256 => "SHA-256",
        DigestAlgorithm::Sha384 => "SHA-384",
        DigestAlgorithm::Sha512 => "SHA-512",
        DigestAlgorithm::Sha3_224 => "SHA3-224",
        DigestAlgorithm::Sha3_256 => "SHA3-256",
        DigestAlgorithm::Sha3_384 => "SHA3-384",
        DigestAlgorithm::Sha3_512 => "SHA3-512",
        DigestAlgorithm::Shake256 => "SHAKE256",
        DigestAlgorithm::Ripemd160 => "RIPEMD-160",
    };
    let count = documents.len();
    let is_batch = count > 1;
    let total_size: usize = documents.iter().map(|doc| doc.size).sum();
    let has_enveloped_xml = documents
        .iter()
        .any(|doc| matches!(&doc.format, Format::Xades(opts) if opts.mode == XmlMode::Enveloped));
    let has_previews: Vec<bool> = documents
        .iter()
        .map(|doc| doc.pdf_preview.is_some())
        .collect();
    let initial_index = has_previews.iter().position(|&has| has).unwrap_or(0);
    let mut selected_index = use_signal(move || initial_index);
    let active_index = selected_index().min(count.saturating_sub(1));
    let active = &documents[active_index];
    let active_has_preview = active.pdf_preview.is_some();
    let mut preview_ready = use_signal(move || !active_has_preview);
    let select_doc = EventHandler::new(move |(idx, has_preview): (usize, bool)| {
        if idx != active_index {
            selected_index.set(idx);
            preview_ready.set(!has_preview);
        }
    });
    let prev_target = active_index
        .checked_sub(1)
        .map(|idx| (idx, has_previews.get(idx).copied().unwrap_or(false)));
    let next_target = (active_index + 1 < count).then(|| {
        let idx = active_index + 1;
        (idx, has_previews.get(idx).copied().unwrap_or(false))
    });
    let active_preview = match &active.format {
        Format::Pades(options) => active
            .pdf_preview
            .clone()
            .zip(options.appearance.as_ref().map(|a| a.page_numbers())),
        _ => None,
    };

    rsx! {
        Card { aria_label: tr(spanish, "Revisión de firma", "Signing review"),
            h2 { {tr(spanish, "Revisa y autoriza la firma", "Review and authorize signing")} }
            dl { class: "details",
                if !is_batch {
                    dt { {tr(spanish, "Documento", "Document")} }
                    dd { id: "sign-document-name", "{active.name} · {format_bytes(active.size)}" }
                } else {
                    dt { {tr(spanish, "Documentos", "Documents")} }
                    dd { id: "sign-document-name",
                        "{count} " {tr(spanish, "archivos", "files")} " · {format_bytes(total_size)}"
                    }
                }
                dt { {tr(spanish, "Certificado", "Certificate")} }
                dd { id: "sign-subject", "{holder}" }
                dt { {tr(spanish, "Emisor", "Issuer")} }
                dd { "{issuer_display}" }
                dt { {tr(spanish, "Origen", "Source")} }
                dd { id: "sign-review-source", "{source}" }
                dt { {tr(spanish, "Algoritmo de firma", "Signature algorithm")} }
                dd { id: "sign-review-algorithm", {algorithm_name(chosen_algorithm)} }
                if !external {
                    dt { {tr(spanish, "Nivel de firma", "Signature level")} }
                    dd { id: "sign-review-level",
                        {match signature_level {
                            SignatureLevel::BaselineB => tr(spanish, "Estándar (B-B)", "Standard (B-B)"),
                            SignatureLevel::BaselineT => tr(spanish, "Con sello de tiempo (B-T)", "Timestamped (B-T)"),
                            SignatureLevel::BaselineLt => tr(spanish, "Largo plazo (B-LT)", "Long-term (B-LT)"),
                            SignatureLevel::BaselineLta => tr(spanish, "Archivado indefinido (B-LTA)", "Archival (B-LTA)"),
                        }}
                    }
                }
                if let Some(bundled) = bundled_asice_count {
                    dt { {tr(spanish, "Contenedor multiarchivo", "Multi-file container")} }
                    dd { id: "sign-review-asice-bundle",
                        if spanish {
                            "Contenedor ETSI ASiC-E con {bundled} archivos"
                        } else {
                            "ETSI ASiC-E container with {bundled} files"
                        }
                    }
                }
                if let Some((ref csc_name, ref csc_url)) = remote_csc {
                    dt { {tr(spanish, "Proveedor remoto (CSC v2)", "Remote provider (CSC v2)")} }
                    dd { id: "sign-review-csc", class: "technical-value wrap-value",
                        "{csc_name} · {csc_url}"
                    }
                }
                if let Some(url) = tsa_url.as_deref() {
                    dt { {tr(spanish, "Sello de tiempo (TSA)", "Timestamp authority (TSA)")} }
                    dd { id: "sign-review-tsa", class: "technical-value wrap-value",
                        "{url} ({tsa_digest_label})"
                    }
                    if let Some(proxy) = proxy_url.as_deref() {
                        dt { {tr(spanish, "Proxy HTTP(S)", "HTTP(S) proxy")} }
                        dd { id: "sign-review-proxy", class: "technical-value wrap-value", "{proxy}" }
                    }
                }
                if !is_batch {
                    dt { {tr(spanish, "Formato", "Format")} }
                    dd { id: "sign-review-format", "{active.format.label()}" }
                    if let Some(target_label) = countersign_target_label(&active.format, spanish) {
                        dt { {tr(spanish, "Objetivo de contrafirma", "Countersignature target")} }
                        dd { id: "sign-review-countersign-target", "{target_label}" }
                    }
                    if let Some(mark) = appearance_summary(&active.format, spanish) {
                        dt { {tr(spanish, "Marca visible", "Visible mark")} }
                        dd { id: "sign-review-appearance", "{mark}" }
                    }
                    if let Format::Pades(options) = &active.format {
                        if let Some(reason) = &options.reason {
                            dt { {tr(spanish, "Motivo", "Reason")} }
                            dd { class: "wrap-value", "{reason}" }
                        }
                        if let Some(location) = &options.location {
                            dt { {tr(spanish, "Ubicación", "Location")} }
                            dd { class: "wrap-value", "{location}" }
                        }
                        if let Some(contact_info) = &options.contact_info {
                            dt { {tr(spanish, "Contacto", "Contact")} }
                            dd { class: "wrap-value", "{contact_info}" }
                        }
                        if let Some(field) = &options.signature_field {
                            dt { {tr(spanish, "Campo de firma", "Signature field")} }
                            dd { class: "technical-value wrap-value", "{field}" }
                        }
                        if options.allow_certified == Some(true) {
                            dt { {tr(spanish, "PDF certificado", "Certified PDF")} }
                            dd {
                                {tr(
                                    spanish,
                                    "Se permite firmar cambios autorizados (DocMDP)",
                                    "Signing authorized changes permitted (DocMDP)",
                                )}
                            }
                        }
                    }
                    if let Some(policy) = active.format.policy() {
                        dt { {tr(spanish, "Política de firma", "Signature policy")} }
                        dd { id: "sign-review-policy", class: "wrap-value",
                            {format_policy_summary(policy)}
                        }
                    }
                    if !active.format.claimed_roles().is_empty() {
                        dt { {tr(spanish, "Rol declarado", "Claimed role")} }
                        dd { id: "sign-review-roles", class: "wrap-value",
                            {active.format.claimed_roles().join(", ")}
                        }
                    }
                    if let Some(place) = active.format.production_place() {
                        dt { {tr(spanish, "Lugar de firma", "Signing location")} }
                        dd { id: "sign-review-production-place", class: "wrap-value",
                            {format_production_place(place)}
                        }
                    }
                }
            }
            if is_batch {
                div { class: "doc-queue",
                    div { class: "doc-queue-header",
                        h3 { {tr(spanish, "Archivos incluidos", "Included files")} }
                        div { class: "doc-queue-nav",
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Icon,
                                disabled: busy || prev_target.is_none(),
                                aria_label: tr(spanish, "Documento anterior", "Previous document"),
                                onclick: move |_| {
                                    if let Some(target) = prev_target {
                                        select_doc.call(target);
                                    }
                                },
                                AppIcon { icon: Icon::Back }
                            }
                            span { class: "doc-queue-counter", "{active_index + 1} / {count}" }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Icon,
                                disabled: busy || next_target.is_none(),
                                aria_label: tr(spanish, "Siguiente documento", "Next document"),
                                onclick: move |_| {
                                    if let Some(target) = next_target {
                                        select_doc.call(target);
                                    }
                                },
                                AppIcon { icon: Icon::Next }
                            }
                        }
                    }
                    ul { class: "doc-queue-list", role: "list",
                        for (idx, doc) in documents.iter().enumerate() {
                            {
                                let mark = appearance_summary(&doc.format, spanish);
                                let badge_label = mark
                                    .clone()
                                    .unwrap_or_else(|| doc.format.label().to_owned());
                                let badge_variant = if doc.pdf_preview.is_some() {
                                    BadgeVariant::Primary
                                } else {
                                    BadgeVariant::Secondary
                                };
                                let has_preview = doc.pdf_preview.is_some();
                                rsx! {
                                    li {
                                        key: "rev-row-{idx}",
                                        class: "doc-queue-item",
                                        "data-interactive": "true",
                                        "data-active": if idx == active_index { "true" } else { "false" },
                                        button {
                                            r#type: "button",
                                            class: "doc-queue-select",
                                            disabled: busy,
                                            aria_current: (idx == active_index).then_some("true"),
                                            onclick: move |_| select_doc.call((idx, has_preview)),
                                            span { class: "doc-queue-index", "{idx + 1}" }
                                            span { class: "doc-queue-meta",
                                                span { class: "doc-queue-name", title: "{doc.name}", "{doc.name}" }
                                                span { class: "doc-queue-sub",
                                                    "{format_bytes(doc.size)} · {doc.format.label()}"
                                                }
                                            }
                                        }
                                        Badge { variant: badge_variant, "{badge_label}" }
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "review-doc-panel",
                    div { class: "review-doc-header",
                        strong { "{active.name}" }
                        span { class: "supporting-text",
                            "{format_bytes(active.size)} · {active.format.label()}"
                        }
                    }
                    dl { class: "details",
                        if let Some(target_label) = countersign_target_label(&active.format, spanish) {
                            dt { {tr(spanish, "Objetivo de contrafirma", "Countersignature target")} }
                            dd { "{target_label}" }
                        }
                        if let Some(mark) = appearance_summary(&active.format, spanish) {
                            dt { {tr(spanish, "Marca visible", "Visible mark")} }
                            dd { "{mark}" }
                        }
                        if let Format::Pades(options) = &active.format {
                            if let Some(reason) = &options.reason {
                                dt { {tr(spanish, "Motivo", "Reason")} }
                                dd { class: "wrap-value", "{reason}" }
                            }
                            if let Some(location) = &options.location {
                                dt { {tr(spanish, "Ubicación", "Location")} }
                                dd { class: "wrap-value", "{location}" }
                            }
                            if let Some(contact_info) = &options.contact_info {
                                dt { {tr(spanish, "Contacto", "Contact")} }
                                dd { class: "wrap-value", "{contact_info}" }
                            }
                            if let Some(field) = &options.signature_field {
                                dt { {tr(spanish, "Campo de firma", "Signature field")} }
                                dd { class: "technical-value wrap-value", "{field}" }
                            }
                            if options.allow_certified == Some(true) {
                                dt { {tr(spanish, "PDF certificado", "Certified PDF")} }
                                dd {
                                    {tr(
                                        spanish,
                                        "Se permite firmar cambios autorizados (DocMDP)",
                                        "Signing authorized changes permitted (DocMDP)",
                                    )}
                                }
                            }
                        }
                        if let Some(policy) = active.format.policy() {
                            dt { {tr(spanish, "Política de firma", "Signature policy")} }
                            dd { class: "wrap-value", {format_policy_summary(policy)} }
                        }
                        if !active.format.claimed_roles().is_empty() {
                            dt { {tr(spanish, "Rol declarado", "Claimed role")} }
                            dd { class: "wrap-value", {active.format.claimed_roles().join(", ")} }
                        }
                        if let Some(place) = active.format.production_place() {
                            dt { {tr(spanish, "Lugar de firma", "Signing location")} }
                            dd { class: "wrap-value", {format_production_place(place)} }
                        }
                    }
                    if let Some((bytes, pages)) = active_preview.clone() {
                        for preview_key in [active_index] {
                            ui::ReviewAppearance {
                                key: "rev-preview-{preview_key}",
                                bytes: bytes.clone(),
                                pages: pages.clone(),
                                es: spanish,
                                password: active.pdf_password.clone(),
                                document_name: Some(active.name.clone()),
                                on_ready: move |ready| preview_ready.set(ready),
                            }
                        }
                    } else if let Some(doc_bytes) = active.pdf_document.clone() {
                        for preview_key in [active_index] {
                            Collapsible {
                                key: "rev-doc-preview-{preview_key}",
                                title: tr(spanish, "Vista previa del documento PDF", "Preview PDF document").to_owned(),
                                ui::PdfDocumentViewer {
                                    bytes: doc_bytes.clone(),
                                    document_name: active.name.clone(),
                                    es: spanish,
                                    password: active.pdf_password.clone(),
                                }
                            }
                        }
                    }
                }
            } else if let Some((bytes, pages)) = active_preview {
                ui::ReviewAppearance {
                    bytes,
                    pages,
                    es: spanish,
                    password: active.pdf_password.clone(),
                    document_name: Some(active.name.clone()),
                    on_ready: move |ready| preview_ready.set(ready),
                }
            } else if let Some(doc_bytes) = active.pdf_document.clone() {
                Collapsible {
                    title: tr(spanish, "Vista previa del documento PDF", "Preview PDF document").to_owned(),
                    ui::PdfDocumentViewer {
                        bytes: doc_bytes,
                        document_name: active.name.clone(),
                        es: spanish,
                        password: active.pdf_password.clone(),
                    }
                }
            }
            Collapsible { title: tr(spanish, "Detalles técnicos", "Technical details").to_owned(), class: "review-technical".to_owned(),
                dl { class: "details",
                    dt { {tr(spanish, "Titular (DN)", "Subject (DN)")} } dd { "{subject}" }
                    dt { {tr(spanish, "Emisor (DN)", "Issuer (DN)")} } dd { "{issuer}" }
                    if !is_batch {
                        dt { {tr(spanish, "Tamaño exacto", "Exact size")} } dd { "{active.size} bytes" }
                        dt { "SHA-256" } dd { id: "sign-document-hash", class: "technical-value", "{active.hash}" }
                    } else {
                        for (idx, doc) in documents.iter().enumerate() {
                            Fragment { key: "doc-hash-{idx}",
                                dt { "#{idx + 1} · {doc.name}" }
                                dd { class: "technical-value", "{doc.hash} ({doc.size} B)" }
                            }
                        }
                    }
                    dt { {tr(spanish, "Número de serie", "Serial number")} } dd { class: "technical-value", "{serial}" }
                    dt { {tr(spanish, "Huella SHA-256", "SHA-256 fingerprint")} } dd { id: "sign-fingerprint", class: "technical-value", "{fingerprint}" }
                    dt { {tr(spanish, "Validez", "Validity")} } dd { "{start} – {end}" }
                    dt { {tr(spanish, "Algoritmo", "Algorithm")} } dd { {algorithm_name(chosen_algorithm)} }
                }
            }
            if has_enveloped_xml {
                p { class: "supporting-text", {tr(spanish, "Se firma el XML canónico; los comentarios no se incluyen.", "Canonical XML is signed; comments are excluded.")} }
            }
            if let Some((_, ref csc_url)) = remote_csc {
                Alert { id: "sign-review-csc-notice".to_owned(), variant: AlertVariant::Info,
                    if spanish {
                        "Firma cualificada remota (CSC API v2 / SCAL2): solo se enviará el resumen criptográfico de la firma (nunca el documento) a {csc_url}."
                    } else {
                        "Remote QES signing (CSC API v2 / SCAL2): only the cryptographic signature digest (never the document) will be transmitted to {csc_url}."
                    }
                }
            }
            if tsa_url.is_some() {
                Alert { id: "sign-review-tsa-notice".to_owned(), variant: AlertVariant::Info,
                    if spanish {
                        "Al firmar se enviará únicamente el resumen {tsa_digest_label} de la firma (nunca el documento) al servidor TSA HTTPS indicado para incrustar un sello de tiempo RFC 3161 (-T)."
                    } else {
                        "When signing, only the {tsa_digest_label} hash of the signature value (never the document) will be sent to the HTTPS TSA server shown above to embed an RFC 3161 (-T) timestamp."
                    }
                }
            }
            Alert { id: "sign-unchecked".to_owned(), variant: AlertVariant::Warning,
                {tr(spanish,
                    "Comprobación local superada. La cadena de confianza, la revocación y la cualificación legal no se verifican aquí; los datos anteriores proceden del propio certificado.",
                    "Local checks passed. Trust chain, revocation and legal qualification are not verified here; the identity details above come from the certificate itself.")}
            }
            ui::CheckField { id: "sign-acknowledge".to_owned(), checked: acknowledged(), disabled: busy || !preview_ready(),
                on_change: move |checked| acknowledged.set(checked),
                if is_batch {
                    if spanish {
                        "Confirmo que quiero firmar estos {count} documentos con este certificado."
                    } else {
                        "I authorize signing these {count} documents with this certificate."
                    }
                } else {
                    {tr(spanish, "Confirmo que quiero firmar este documento con este certificado.", "I authorize signing this document with this certificate.")}
                }
            }
            div { class: "actions",
                Button { variant: ButtonVariant::Primary, id: "sign-save", disabled: busy || !preview_ready() || !acknowledged(),
                    onclick: move |event| on_sign.call(event),
                    if external && save_browser_copy {
                        {tr(spanish, "Elegir destino, firmar y enviar…", "Choose file, sign and send…")}
                    } else if external {
                        {tr(spanish, "Firmar y enviar", "Sign and send")}
                    } else if is_batch {
                        {tr(spanish, "Elegir carpeta y firmar…", "Choose folder and sign…")}
                    } else {
                        {tr(spanish, "Firmar y guardar…", "Sign and save…")}
                    }
                }
                Button { id: "sign-cancel", disabled: busy, onclick: move |event| on_cancel.call(event),
                    {tr(spanish, "Cancelar", "Cancel")}
                }
            }
        }
    }
}

fn format_policy_summary(policy: &SignaturePolicy) -> String {
    let digest = match policy.hash_algorithm {
        PolicyDigestAlgorithm::Sha1 => "SHA-1",
        PolicyDigestAlgorithm::Sha256 => "SHA-256",
        PolicyDigestAlgorithm::Sha384 => "SHA-384",
        PolicyDigestAlgorithm::Sha512 => "SHA-512",
    };
    match policy.description.as_deref() {
        Some(desc) if !desc.trim().is_empty() => {
            format!("{desc} ({}, {digest})", policy.identifier)
        }
        _ => format!("{} ({digest})", policy.identifier),
    }
}

fn countersign_target_label(format: &Format, spanish: bool) -> Option<&'static str> {
    let target = match format {
        Format::Cades(opts) if opts.operation == SignOperation::Countersign => {
            opts.countersign_target
        }
        Format::Xades(opts) if opts.operation == SignOperation::Countersign => {
            opts.countersign_target
        }
        _ => return None,
    };
    Some(match target {
        CountersignTarget::Leafs => tr(
            spanish,
            "Solo nodos hoja (leafs)",
            "Leaf nodes only (leafs)",
        ),
        CountersignTarget::Tree => tr(
            spanish,
            "Todo el árbol (tree)",
            "Full signature tree (tree)",
        ),
    })
}

fn format_production_place(place: &SignatureProductionPlace) -> String {
    [
        place.city.as_deref(),
        place.state_or_province.as_deref(),
        place.postal_code.as_deref(),
        place.country_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter(|part| !part.trim().is_empty())
    .collect::<Vec<_>>()
    .join(", ")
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
