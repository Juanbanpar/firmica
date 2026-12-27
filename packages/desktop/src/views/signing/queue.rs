use crate::signing::DocumentInput;
use dioxus::prelude::*;
use firmica_core::preferences::SignatureLevel;
use firmica_signing::format::{
    AsicContainerKind, AsicSignatureFormat, Format, PdfOptions, SignOperation, TemplateFields,
};
use secrecy::SecretString;
use std::path::PathBuf;
use ui::{
    format_bytes, tr, Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize,
    ButtonVariant, Card, CheckField, Collapsible, Icon, Input, PdfPlacementBlueprint,
    SelectedDocument, SignatureStep,
};

/// One queued local document and its independent signature settings.
#[derive(Clone, PartialEq)]
pub(super) struct QueuedDocument {
    pub id: u64,
    pub path: Option<PathBuf>,
    pub document: SelectedDocument,
    pub format: Format,
    pub visible_incomplete: bool,
    pub pdf_password: String,
    pub revision: u64,
}

impl QueuedDocument {
    pub(super) fn new_with_config(
        id: u64,
        path: Option<PathBuf>,
        document: SelectedDocument,
        config: &crate::signing_config::SigningConfig,
    ) -> Self {
        let format = config.default_format_for_document(document.name(), document.bytes());
        let visible_incomplete =
            config.pades.visible_by_default && matches!(format, Format::Pades(_));
        Self {
            id,
            path,
            document,
            format,
            visible_incomplete,
            pdf_password: String::new(),
            revision: 0,
        }
    }

    pub(super) fn is_pdf_target(&self) -> bool {
        self.document.is_pdf() || matches!(self.format, Format::Pades(_))
    }

    pub(super) fn into_signing_input(self) -> DocumentInput {
        let (name, bytes) = self.document.into_signing_input();
        let pdf_password =
            (!self.pdf_password.is_empty()).then(|| SecretString::from(self.pdf_password));
        DocumentInput {
            name,
            bytes,
            format: self.format,
            pdf_password,
        }
    }
}

pub(super) fn format_badge(
    format: &Format,
    visible_incomplete: bool,
    spanish: bool,
) -> (String, BadgeVariant) {
    if visible_incomplete {
        return (
            tr(spanish, "Sin posición", "Needs position").to_owned(),
            BadgeVariant::Warning,
        );
    }
    match format {
        Format::Pades(options) => {
            if let Some(appearance) = &options.appearance {
                let count = appearance.placements.len();
                let label = if count == 1 {
                    tr(spanish, "Visible (1 marca)", "Visible (1 mark)").to_owned()
                } else {
                    format!("{} ({count})", tr(spanish, "Visible", "Visible"))
                };
                (label, BadgeVariant::Primary)
            } else {
                (
                    tr(spanish, "PDF · Invisible", "PDF · Invisible").to_owned(),
                    BadgeVariant::Secondary,
                )
            }
        }
        other => (other.label().to_owned(), BadgeVariant::Secondary),
    }
}

pub(super) fn apply_to_all_pdfs(
    queue: &mut [QueuedDocument],
    active_index: usize,
    blueprint: Option<PdfPlacementBlueprint>,
    spanish: bool,
) -> String {
    let (shared_reason, shared_location, shared_contact, shared_policy) = queue
        .get(active_index)
        .and_then(|item| match &item.format {
            Format::Pades(options) => Some((
                options.reason.clone(),
                options.location.clone(),
                options.contact_info.clone(),
                options.policy.clone(),
            )),
            _ => None,
        })
        .unwrap_or((None, None, None, None));
    let mut total = 0_usize;
    let mut updated = 0_usize;
    for (index, item) in queue.iter_mut().enumerate() {
        if !item.is_pdf_target() {
            continue;
        }
        total += 1;
        let mut base = match &item.format {
            Format::Pades(existing) => existing.clone(),
            _ => PdfOptions::default(),
        };
        base.reason = shared_reason.clone().or(base.reason);
        base.location = shared_location.clone().or(base.location);
        base.contact_info = shared_contact.clone().or(base.contact_info);
        base.policy = shared_policy.clone().or(base.policy);
        base.deferred_pages.clear();
        match &blueprint {
            Some(bp) => {
                if let Some(appearance) = bp.apply_to_pdf(item.document.bytes()) {
                    base.appearance = Some(appearance);
                    item.format = Format::Pades(base);
                    item.visible_incomplete = false;
                    if index != active_index {
                        item.revision += 1;
                    }
                    updated += 1;
                }
            }
            None => {
                base.appearance = None;
                item.format = Format::Pades(base);
                item.visible_incomplete = false;
                if index != active_index {
                    item.revision += 1;
                }
                updated += 1;
            }
        }
    }
    if blueprint.is_none() {
        if spanish {
            format!("Firma invisible aplicada a los {updated} PDF.")
        } else {
            format!("Invisible signature applied to all {updated} PDFs.")
        }
    } else if updated == total {
        if spanish {
            format!("Posición aplicada a los {updated} PDF.")
        } else {
            format!("Placement applied to all {updated} PDFs.")
        }
    } else {
        let skipped = total.saturating_sub(updated);
        if spanish {
            format!("Aplicado a {updated} de {total} PDF ({skipped} sin esas páginas).")
        } else {
            format!("Applied to {updated} of {total} PDFs ({skipped} lacked those pages).")
        }
    }
}

#[component]
pub(super) fn QueueSignatureWorkspace(
    mut documents: Signal<Vec<QueuedDocument>>,
    mut active_index: Signal<usize>,
    certificate: Option<TemplateFields>,
    mut signature_level: Signal<SignatureLevel>,
    mut tsa_url: Signal<String>,
    mut bundle_asice: Signal<bool>,
    es: bool,
    busy: bool,
    on_remove: EventHandler<usize>,
    on_next: EventHandler<MouseEvent>,
) -> Element {
    let (tsa_digest_label, default_template) = use_hook(|| {
        let cfg = crate::signing_config::load().unwrap_or_default();
        let digest = cfg.crypto_agility_policy().tsa_digest;
        let label = match digest {
            firmica_signing::DigestAlgorithm::Sha1 => "SHA-1",
            firmica_signing::DigestAlgorithm::Sha224 => "SHA-224",
            firmica_signing::DigestAlgorithm::Sha256 => "SHA-256",
            firmica_signing::DigestAlgorithm::Sha384 => "SHA-384",
            firmica_signing::DigestAlgorithm::Sha512 => "SHA-512",
            firmica_signing::DigestAlgorithm::Sha3_224 => "SHA3-224",
            firmica_signing::DigestAlgorithm::Sha3_256 => "SHA3-256",
            firmica_signing::DigestAlgorithm::Sha3_384 => "SHA3-384",
            firmica_signing::DigestAlgorithm::Sha3_512 => "SHA3-512",
            firmica_signing::DigestAlgorithm::Shake256 => "SHAKE256",
            firmica_signing::DigestAlgorithm::Ripemd160 => "RIPEMD-160",
        };
        let tpl =
            (!cfg.pades.default_template.trim().is_empty()).then_some(cfg.pades.default_template);
        (label, tpl)
    });
    let mut apply_notice = use_signal(|| None::<String>);
    let list = documents.read();
    let count = list.len();
    if count == 0 {
        return rsx! {};
    }
    let current_index = active_index().min(count - 1);
    let active = list[current_index].clone();
    let pdf_count = list.iter().filter(|item| item.is_pdf_target()).count();
    let bundling_asice = count > 1 && bundle_asice();
    let any_incomplete = !bundling_asice && list.iter().any(|item| item.visible_incomplete);
    let has_countersign = list.iter().any(|item| {
        matches!(
            &item.format,
            Format::Cades(opts) if opts.operation == SignOperation::Countersign
        ) || matches!(
            &item.format,
            Format::Xades(opts) if opts.operation == SignOperation::Countersign
        )
    });
    let level = signature_level();
    let needs_tsa = level.requires_tsa();
    let tsa_url_valid = firmica_transport::tsa::validate_tsa_url(tsa_url.read().trim()).is_ok();
    let tsa_blocking = needs_tsa && (has_countersign || !tsa_url_valid);
    let active_is_pdf = active.is_pdf_target();
    let active_pdf_password = active.pdf_password.clone();
    let rows: Vec<(u64, String, usize, String, BadgeVariant)> = list
        .iter()
        .map(|item| {
            let (badge, variant) = format_badge(&item.format, item.visible_incomplete, es);
            (
                item.id,
                item.document.name().to_owned(),
                item.document.bytes().len(),
                badge,
                variant,
            )
        })
        .collect();
    drop(list);

    let next_label = if count > 1 {
        Some(format!(
            "{} ({count})",
            tr(es, "Revisar y firmar", "Review and sign")
        ))
    } else {
        None
    };

    rsx! {
        if count > 1 {
            Card { class: "doc-queue".to_owned(),
                div { class: "doc-queue-header",
                    h3 {
                        {tr(es, "Documentos a firmar", "Documents to sign")} " ({count})"
                    }
                    div { class: "doc-queue-nav",
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Icon,
                            disabled: busy || current_index == 0,
                            aria_label: tr(es, "Documento anterior", "Previous document"),
                            onclick: move |_| {
                                apply_notice.set(None);
                                active_index.set(current_index.saturating_sub(1));
                            },
                            AppIcon { icon: Icon::Back }
                        }
                        span { class: "doc-queue-counter", "{current_index + 1} / {count}" }
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Icon,
                            disabled: busy || current_index + 1 >= count,
                            aria_label: tr(es, "Siguiente documento", "Next document"),
                            onclick: move |_| {
                                apply_notice.set(None);
                                active_index.set((current_index + 1).min(count - 1));
                            },
                            AppIcon { icon: Icon::Next }
                        }
                    }
                }
                ul { class: "doc-queue-list", role: "list",
                    aria_label: tr(es, "Lista de documentos a firmar", "List of documents to sign"),
                    for (idx, (doc_id, name, size, badge_text, badge_variant)) in rows.into_iter().enumerate() {
                        li {
                            key: "queue-row-{doc_id}",
                            class: "doc-queue-item",
                            "data-interactive": "true",
                            "data-active": if idx == current_index { "true" } else { "false" },
                            button {
                                r#type: "button",
                                class: "doc-queue-select",
                                disabled: busy,
                                aria_current: (idx == current_index).then_some("true"),
                                onclick: move |_| {
                                    apply_notice.set(None);
                                    active_index.set(idx);
                                },
                                span { class: "doc-queue-index", "{idx + 1}" }
                                span { class: "doc-queue-meta",
                                    span { class: "doc-queue-name", title: "{name}", "{name}" }
                                    span { class: "doc-queue-sub", "{format_bytes(size)}" }
                                }
                            }
                            span { class: "doc-queue-trailing",
                                Badge { variant: badge_variant, "{badge_text}" }
                                if count > 1 {
                                    Button {
                                        variant: ButtonVariant::Ghost,
                                        size: ButtonSize::Icon,
                                        disabled: busy,
                                        aria_label: tr(es, "Quitar documento", "Remove document"),
                                        onclick: move |_| {
                                            apply_notice.set(None);
                                            on_remove.call(idx);
                                        },
                                        AppIcon { icon: Icon::Close }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for editor_key in [format!("doc-editor-{}-{}", active.id, active.revision)] {
            ActiveDocumentEditor {
                key: "{editor_key}",
                document: active.document.clone(),
                initial_format: active.format.clone(),
                initial_visible: active.visible_incomplete,
                certificate: certificate.clone(),
                es,
                busy,
                pdf_count,
                default_template: default_template.clone(),
                apply_notice: apply_notice(),
                next_label: next_label.clone(),
                next_disabled: any_incomplete || tsa_blocking,
                pdf_password: (!active_pdf_password.is_empty()).then(|| active_pdf_password.clone()),
                on_format_change: move |(next_format, incomplete)| {
                    let mut list = documents.write();
                    if let Some(entry) = list.get_mut(current_index) {
                        entry.format = next_format;
                        entry.visible_incomplete = incomplete;
                    }
                },
                on_apply_all_pdfs: move |blueprint| {
                    let notice =
                        apply_to_all_pdfs(&mut documents.write(), current_index, blueprint, es);
                    apply_notice.set(Some(notice));
                },
                on_next,
            }
        }
        if count > 1 {
            Card {
                CheckField {
                    id: "sign-bundle-asice".to_owned(),
                    checked: bundle_asice(),
                    disabled: busy,
                    on_change: move |checked: bool| {
                        bundle_asice.set(checked);
                        if checked {
                            let mut list = documents.write();
                            if let Some(first) = list.first_mut() {
                                if !matches!(
                                    first.format,
                                    Format::Asic(ref o) if o.kind == AsicContainerKind::Extended
                                ) {
                                    first.format = Format::asic(
                                        AsicContainerKind::Extended,
                                        AsicSignatureFormat::Cades,
                                    );
                                    first.visible_incomplete = false;
                                    first.revision += 1;
                                }
                            }
                            active_index.set(0);
                        }
                    },
                    if es {
                        "Combinar los {count} archivos en un único contenedor ETSI ASiC-E (.asice)"
                    } else {
                        "Combine all {count} files into one ETSI ASiC-E container (.asice)"
                    }
                }
                if bundling_asice {
                    p { class: "supporting-text",
                        {tr(
                            es,
                            "Todos los archivos de la cola se empaquetarán juntos en un único contenedor ASiC-E firmado con una sola firma.",
                            "All queued files will be packaged together into a single ASiC-E container covered by one signature.",
                        )}
                    }
                }
            }
        }
        if active_is_pdf && !bundling_asice {
            Card {
                Collapsible {
                    title: tr(es, "¿PDF protegido con contraseña de apertura?", "Password-protected PDF?").to_owned(),
                    label { class: "field-label",
                        {tr(es, "Contraseña de apertura del PDF (opcional)", "PDF open password (optional)")}
                        Input {
                            id: "sign-pdf-password".to_owned(),
                            r#type: "password".to_owned(),
                            autocomplete: "off".to_owned(),
                            value: active_pdf_password,
                            placeholder: tr(es, "Déjalo vacío si el PDF no está cifrado", "Leave blank if the PDF is not encrypted").to_owned(),
                            disabled: busy,
                            oninput: move |event: FormEvent| {
                                let mut list = documents.write();
                                if let Some(entry) = list.get_mut(current_index) {
                                    entry.pdf_password = event.value();
                                }
                            },
                        }
                    }
                }
            }
        }
        Card {
            label { class: "field-label",
                {tr(es, "Nivel de firma y longevidad (AdES)", "Signature level & longevity (AdES)")}
                select {
                    id: "sign-ades-level",
                    class: "dx-input",
                    value: level.as_str(),
                    disabled: busy,
                    onchange: move |event: FormEvent| {
                        let next = match event.value().as_str() {
                            "b_t" => SignatureLevel::BaselineT,
                            "b_lt" => SignatureLevel::BaselineLt,
                            "b_lta" => SignatureLevel::BaselineLta,
                            _ => SignatureLevel::BaselineB,
                        };
                        signature_level.set(next);
                    },
                    option { value: "b_b",
                        {tr(es, "Estándar (B-B) — Firma sin conexión", "Standard (B-B) — Offline signature")}
                    }
                    option { value: "b_t",
                        {tr(es, "Con sello de tiempo (B-T) — Prueba la fecha con TSA", "Timestamped (B-T) — Proves signing time via TSA")}
                    }
                    option { value: "b_lt",
                        {tr(es, "Largo plazo (B-LT) — Incrusta cadena y OCSP/CRL", "Long-term (B-LT) — Embeds chain & OCSP/CRL")}
                    }
                    option { value: "b_lta",
                        {tr(es, "Archivado indefinido (B-LTA) — Largo plazo + sello de archivo", "Archival (B-LTA) — Long-term + archive timestamp")}
                    }
                }
            }
            if needs_tsa {
                label { class: "field-label",
                    {tr(es, "Servidor TSA (HTTPS)", "TSA server URL (HTTPS)")}
                    Input {
                        id: "sign-tsa-url".to_owned(),
                        r#type: "url".to_owned(),
                        value: tsa_url(),
                        placeholder: "https://tsa.example.org/tsr".to_owned(),
                        disabled: busy,
                        oninput: move |event: FormEvent| tsa_url.set(event.value()),
                    }
                }
                p { class: "supporting-text",
                    if level.requires_ltv() {
                        if es {
                            "En un solo paso: firma el documento, solicita el sello {tsa_digest_label} (solo se envía el resumen), descarga certificados intermedios (AIA) y estados OCSP/CRL, e incrusta los datos de validación a largo plazo."
                        } else {
                            "In one step: signs the document, requests a {tsa_digest_label} timestamp (hash only), fetches intermediate CA certificates (AIA) and OCSP/CRL status, and embeds long-term validation data."
                        }
                    } else if es {
                        "Solo se envía el resumen {tsa_digest_label} de la firma (nunca el documento) y confirmarás la URL en el paso de revisión."
                    } else {
                        "Only the {tsa_digest_label} hash of the signature value (never the document) is sent, and you will confirm the URL on the review step."
                    }
                }
                if has_countersign {
                    Alert { variant: AlertVariant::Warning,
                        {tr(
                            es,
                            "El sellado de tiempo no está disponible para contrafirmas.",
                            "Timestamping is not available for countersignatures.",
                        )}
                    }
                } else if !tsa_url_valid {
                    Alert { variant: AlertVariant::Warning,
                        {tr(
                            es,
                            "Introduce una URL pública con https:// válida para continuar.",
                            "Enter a valid public https:// URL to continue.",
                        )}
                    }
                }
            }
        }
    }
}

#[component]
fn ActiveDocumentEditor(
    document: SelectedDocument,
    initial_format: Format,
    initial_visible: bool,
    certificate: Option<TemplateFields>,
    es: bool,
    busy: bool,
    pdf_count: usize,
    default_template: Option<String>,
    apply_notice: Option<String>,
    next_label: Option<String>,
    next_disabled: bool,
    #[props(default)] pdf_password: Option<String>,
    on_format_change: EventHandler<(Format, bool)>,
    on_apply_all_pdfs: EventHandler<Option<PdfPlacementBlueprint>>,
    on_next: EventHandler<MouseEvent>,
) -> Element {
    let format = use_signal(|| initial_format);
    rsx! {
        SignatureStep {
            document,
            format,
            certificate,
            es,
            desktop: true,
            busy,
            initial_visible,
            pdf_count,
            default_template,
            pdf_password,
            on_format_change,
            on_apply_all_pdfs,
            apply_notice,
            next_label,
            next_disabled,
            on_next,
        }
    }
}
