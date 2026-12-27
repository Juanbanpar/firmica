use crate::{
    format_bytes, t, tr, try_use_locale, AppIcon, Button, ButtonSize, ButtonVariant, Card,
    Collapsible, Icon, Input, Item, Locale, PdfPlacementBlueprint, Switch, TextKey,
};
use dioxus::prelude::*;
use firmica_signing::format::{
    AsicContainerKind, AsicFormatOptions, AsicSignatureFormat, CadesOptions, CbadesFormatOptions,
    ContentMode, CountersignTarget, Format, JadesFormatOptions, JadesSerialization, PdfOptions,
    SignOperation, SignaturePolicy, TemplateFields, XadesOptions, XmlMode, MAX_PDF_METADATA_BYTES,
};
use std::sync::Arc;

/// One immutable selection shared by the preview and the signing review.
#[derive(Clone, PartialEq)]
pub struct SelectedDocument {
    name: String,
    bytes: Arc<[u8]>,
}

impl SelectedDocument {
    /// Retain the name and bytes supplied by a bounded platform file picker.
    pub fn new(name: String, bytes: Vec<u8>) -> Self {
        Self {
            name,
            bytes: bytes.into(),
        }
    }

    /// The file name for the signing review.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The selected document bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Cheap clone of the shared document byte buffer.
    pub(crate) fn bytes_arc(&self) -> Arc<[u8]> {
        self.bytes.clone()
    }

    /// Report whether this document looks like a PDF by header or filename extension.
    pub fn is_pdf(&self) -> bool {
        self.bytes.starts_with(b"%PDF-") || self.name.to_ascii_lowercase().ends_with(".pdf")
    }

    /// Report whether this document looks like an unsigned Spanish FacturaE XML invoice.
    pub fn is_facturae_xml(&self) -> bool {
        let head = utf8_xml_head(&self.bytes);
        head.is_some_and(|text| {
            (text.contains("<Facturae") || text.contains(":Facturae")) && !self.is_signed_xml()
        })
    }

    /// Report whether this document looks like an XML file containing an XMLDSig `<Signature>`.
    pub fn is_signed_xml(&self) -> bool {
        let Some(text) = std::str::from_utf8(&self.bytes).ok() else {
            return false;
        };
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        trimmed.starts_with('<')
            && text.contains("http://www.w3.org/2000/09/xmldsig#")
            && (text.contains("<ds:Signature") || text.contains("<Signature"))
    }

    /// Report whether this document looks like an existing CAdES/CMS signature container.
    pub fn is_signed_cms(&self) -> bool {
        let lower = self.name.to_ascii_lowercase();
        (lower.ends_with(".csig") || lower.ends_with(".p7s") || lower.ends_with(".p7m"))
            && self.bytes.first() == Some(&0x30)
    }

    /// Prefer an in-document signature for PDFs, FacturaE 3.1 for Spanish XML invoices,
    /// co-sign for already-signed XML/CMS containers, and attached CAdES elsewhere.
    pub fn default_format(&self) -> Format {
        if self.is_pdf() {
            Format::Pades(PdfOptions::default())
        } else if self.is_signed_xml() {
            Format::Xades(XadesOptions {
                operation: SignOperation::Cosign,
                ..XadesOptions::new(XmlMode::Enveloped)
            })
        } else if self.is_facturae_xml() {
            Format::Xades(XadesOptions::facturae())
        } else if self.is_signed_cms() {
            Format::Cades(CadesOptions {
                operation: SignOperation::Cosign,
                ..CadesOptions::new(ContentMode::Attached)
            })
        } else {
            Format::cades(ContentMode::Attached)
        }
    }

    /// Move the snapshot into an owned input for the signing engine.
    pub fn into_signing_input(self) -> (String, Vec<u8>) {
        (self.name, self.bytes.to_vec())
    }
}

/// The local signing screen steps: Document -> Certificate -> Signature -> Review.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningStep {
    Document,
    Certificate,
    Signature,
    Review,
}

impl SigningStep {
    /// Return the preceding step, when one exists.
    pub fn previous(self) -> Option<Self> {
        match self {
            Self::Document => None,
            Self::Certificate => Some(Self::Document),
            Self::Signature => Some(Self::Certificate),
            Self::Review => Some(Self::Signature),
        }
    }

    fn title(self, locale: Locale) -> &'static str {
        match self {
            Self::Document => t(locale, TextKey::SigningStepDocument),
            Self::Certificate => t(locale, TextKey::SigningStepCertificate),
            Self::Signature => t(locale, TextKey::SigningStepSignature),
            Self::Review => t(locale, TextKey::SigningStepReview),
        }
    }
}

/// Present the current signing step and keep the selected document and certificate in view.
#[component]
pub fn SigningLayout(
    step: SigningStep,
    es: bool,
    document: Option<(String, usize)>,
    certificate_label: Option<String>,
    #[props(default)] mobile: bool,
    #[props(default)] finished: bool,
    busy: bool,
    on_back: EventHandler<MouseEvent>,
    on_close_review: Option<EventHandler<MouseEvent>>,
    children: Element,
) -> Element {
    let locale = try_use_locale().unwrap_or(if es { Locale::Es } else { Locale::En });
    use_effect(use_reactive((&step, &finished), |_| {
        document::eval(
            r#"window.scrollTo(0, 0);
            requestAnimationFrame(() => {
                const heading = document.querySelector(".workflow-toolbar h1, .signing-content h2");
                if (heading) {
                    heading.tabIndex = -1;
                    heading.focus({ preventScroll: true });
                }
            });"#,
        );
    }));
    let labels = [
        SigningStep::Document,
        SigningStep::Certificate,
        SigningStep::Signature,
        SigningStep::Review,
    ];
    let show_summary =
        document.is_some() && matches!(step, SigningStep::Certificate | SigningStep::Signature);
    let back = step.previous().is_some() && step != SigningStep::Review;
    let number = labels
        .iter()
        .position(|item| *item == step)
        .unwrap_or_default()
        + 1;
    rsx! {
        if mobile && step != SigningStep::Document {
            header { class: "workflow-toolbar",
                if back {
                    Button { class: "workflow-back", variant: ButtonVariant::Ghost, disabled: busy, onclick: on_back, "data-native-back": "true",
                        aria_label: t(locale, TextKey::ActionBack),
                        AppIcon { icon: Icon::Back }
                    }
                } else if let Some(close) = on_close_review.filter(|_| step == SigningStep::Review && !finished) {
                    Button { class: "workflow-back", variant: ButtonVariant::Ghost, disabled: busy, onclick: close, "data-native-back": "true",
                        aria_label: t(locale, TextKey::ActionCancelReview),
                        AppIcon { icon: Icon::Back }
                    }
                }
                h1 { if finished { {t(locale, TextKey::SigningResultHeading)} } else { {step.title(locale)} } }
            }
            if !finished {
                p { class: "mobile-progress",
                    {t(locale, TextKey::SigningStepProgressWord)} " {number} " {t(locale, TextKey::SigningStepOfWord)} " 4"
                }
            }
        } else if !mobile && !finished {
            ol { class: "signing-steps", role: "list", aria_label: t(locale, TextKey::SigningStepsAria),
                for (index, item) in labels.into_iter().enumerate() {
                    li {
                        aria_current: (item == step).then_some("step"),
                        "data-complete": if index + 1 < number { "true" } else { "false" },
                        span { class: "step-number", "{index + 1}" }
                        span { {item.title(locale)} }
                    }
                }
            }
        }
        div { class: "signing-layout",
            if show_summary {
                if let Some((name, size)) = document {
                    aside { class: "selection-strip", aria_label: t(locale, TextKey::SigningCurrentSelection),
                        Item { label: name, icon: Icon::Document, description: format_bytes(size) }
                        if let Some(cert) = certificate_label.filter(|_| step == SigningStep::Signature) {
                            Item { label: cert, icon: Icon::Certificate }
                        }
                    }
                }
            }
            div { class: "signing-content",
                {children}
                if back && !mobile {
                    Button { variant: ButtonVariant::Ghost, disabled: busy, onclick: on_back,
                        AppIcon { icon: Icon::Back }
                        {t(locale, TextKey::ActionBack)}
                    }
                }
            }
        }
    }
}

/// A consistent finish screen for a successfully saved signature.
#[component]
pub fn SigningResult(
    es: bool,
    output: Option<String>,
    on_reset: EventHandler<MouseEvent>,
    on_open: Option<EventHandler<MouseEvent>>,
    on_share: Option<EventHandler<MouseEvent>>,
    on_verify: Option<EventHandler<MouseEvent>>,
    #[props(default)] action_error: bool,
) -> Element {
    let locale = try_use_locale().unwrap_or(if es { Locale::Es } else { Locale::En });
    rsx! {
        Card { class: "result-card",
            span { class: "entry-icon", AppIcon { icon: Icon::Done } }
            h2 { role: "status", {t(locale, TextKey::SigningResultDocumentSigned)} }
            if let Some(output) = output { p { class: "wrap-value supporting-text", "{output}" } }
            div { class: "actions",
                if let Some(open) = on_open {
                    Button { onclick: open, {t(locale, TextKey::SigningResultOpenCopy)} }
                }
                if let Some(share) = on_share {
                    Button { onclick: share, {t(locale, TextKey::SigningResultShare)} }
                }
                if let Some(verify) = on_verify {
                    Button { variant: ButtonVariant::Primary, onclick: verify,
                        {t(locale, TextKey::SigningResultVerifyFile)}
                    }
                }
                Button { variant: if on_verify.is_some() { ButtonVariant::Ghost } else { ButtonVariant::Primary },
                    onclick: on_reset, "data-native-back": "true", {t(locale, TextKey::SigningResultSignAnother)}
                }
            }
            if action_error {
                crate::Alert { variant: crate::AlertVariant::Destructive,
                    {t(locale, TextKey::SigningResultOpenError)}
                }
            }
        }
    }
}

/// Button for a user's deliberate transition to the next signing step.
#[component]
pub fn ContinueSigning(es: bool, disabled: bool, onclick: EventHandler<MouseEvent>) -> Element {
    let locale = try_use_locale().unwrap_or(if es { Locale::Es } else { Locale::En });
    rsx! {
        Button { variant: ButtonVariant::Primary, disabled, onclick,
            {t(locale, TextKey::ActionContinue)}
            AppIcon { icon: Icon::Next }
        }
    }
}

/// Choose a local signature format and optionally position its PDF appearance.
#[component]
pub fn SignatureStep(
    document: SelectedDocument,
    mut format: Signal<Format>,
    certificate: Option<TemplateFields>,
    es: bool,
    #[props(default)] desktop: bool,
    #[props(default)] busy: bool,
    #[props(default)] initial_visible: bool,
    #[props(default = 1)] pdf_count: usize,
    on_format_change: Option<EventHandler<(Format, bool)>>,
    on_apply_all_pdfs: Option<EventHandler<Option<PdfPlacementBlueprint>>>,
    apply_notice: Option<String>,
    next_label: Option<String>,
    #[props(default)] next_disabled: bool,
    #[props(default)] default_template: Option<String>,
    #[props(default)] pdf_password: Option<String>,
    on_next: EventHandler<MouseEvent>,
) -> Element {
    let current = format();
    let mut visible = use_signal(|| {
        initial_visible
            || matches!(&current, Format::Pades(options) if options.appearance.is_some())
    });
    let mut blueprint = use_signal(|| None::<PdfPlacementBlueprint>);
    let _ = desktop;
    let is_pades = matches!(current, Format::Pades(_));
    let (appearance, pdf_reason, pdf_location, pdf_contact) = match &current {
        Format::Pades(options) => (
            options.appearance.clone(),
            options.reason.clone().unwrap_or_default(),
            options.location.clone().unwrap_or_default(),
            options.contact_info.clone().unwrap_or_default(),
        ),
        _ => (None, String::new(), String::new(), String::new()),
    };
    let effective_certificate = certificate.map(|mut fields| {
        if !pdf_reason.is_empty() {
            fields.reason = Some(pdf_reason.clone());
        }
        if !pdf_location.is_empty() {
            fields.location = Some(pdf_location.clone());
        }
        if !pdf_contact.is_empty() {
            fields.contact_info = Some(pdf_contact.clone());
        }
        fields
    });
    let update_pdf_metadata = move |field: PdfMetadataField, raw: String| {
        let mut options = match format.peek().clone() {
            Format::Pades(options) => options,
            _ => return,
        };
        let sanitized = sanitize_pdf_metadata(&raw);
        match field {
            PdfMetadataField::Reason => options.reason = sanitized,
            PdfMetadataField::Location => options.location = sanitized,
            PdfMetadataField::ContactInfo => options.contact_info = sanitized,
        }
        emit_format(format, on_format_change, Format::Pades(options), visible());
    };
    let choose = move |event: FormEvent| {
        let prev = format.peek().clone();
        let next = match event.value().as_str() {
            "pades" => match prev {
                Format::Pades(mut opts) => {
                    opts.appearance = None;
                    opts.deferred_pages.clear();
                    Format::Pades(opts)
                }
                other => Format::Pades(PdfOptions {
                    policy: other.policy().filter(|p| p.oid().is_some()).cloned(),
                    ..PdfOptions::default()
                }),
            },
            "attached" => match prev {
                Format::Cades(mut opts) => {
                    opts.mode = ContentMode::Attached;
                    opts.operation = SignOperation::Sign;
                    Format::Cades(opts)
                }
                other => Format::Cades(CadesOptions {
                    policy: other.policy().filter(|p| p.oid().is_some()).cloned(),
                    ..CadesOptions::new(ContentMode::Attached)
                }),
            },
            "detached" => match prev {
                Format::Cades(mut opts) => {
                    opts.mode = ContentMode::Detached;
                    opts.operation = SignOperation::Sign;
                    Format::Cades(opts)
                }
                other => Format::Cades(CadesOptions {
                    policy: other.policy().filter(|p| p.oid().is_some()).cloned(),
                    ..CadesOptions::new(ContentMode::Detached)
                }),
            },
            "cosign-cades" => match prev {
                Format::Cades(mut opts) => {
                    opts.operation = SignOperation::Cosign;
                    Format::Cades(opts)
                }
                other => Format::Cades(CadesOptions {
                    operation: SignOperation::Cosign,
                    policy: other.policy().filter(|p| p.oid().is_some()).cloned(),
                    ..CadesOptions::new(ContentMode::Attached)
                }),
            },
            "countersign-cades" => match prev {
                Format::Cades(mut opts) => {
                    opts.operation = SignOperation::Countersign;
                    Format::Cades(opts)
                }
                other => Format::Cades(CadesOptions {
                    operation: SignOperation::Countersign,
                    policy: other.policy().filter(|p| p.oid().is_some()).cloned(),
                    ..CadesOptions::new(ContentMode::Attached)
                }),
            },
            "xml" => match prev {
                Format::Xades(mut opts) => {
                    opts.mode = XmlMode::Enveloped;
                    opts.operation = SignOperation::Sign;
                    opts.facturae = false;
                    Format::Xades(opts)
                }
                other => Format::Xades(XadesOptions {
                    policy: other.policy().cloned(),
                    ..XadesOptions::new(XmlMode::Enveloped)
                }),
            },
            "cosign-xades" => match prev {
                Format::Xades(mut opts) => {
                    opts.mode = XmlMode::Enveloped;
                    opts.operation = SignOperation::Cosign;
                    opts.facturae = false;
                    Format::Xades(opts)
                }
                other => Format::Xades(XadesOptions {
                    operation: SignOperation::Cosign,
                    policy: other.policy().cloned(),
                    ..XadesOptions::new(XmlMode::Enveloped)
                }),
            },
            "countersign-xades" => match prev {
                Format::Xades(mut opts) => {
                    opts.mode = XmlMode::Enveloped;
                    opts.operation = SignOperation::Countersign;
                    opts.facturae = false;
                    Format::Xades(opts)
                }
                other => Format::Xades(XadesOptions {
                    operation: SignOperation::Countersign,
                    policy: other.policy().cloned(),
                    ..XadesOptions::new(XmlMode::Enveloped)
                }),
            },
            "facturae" => match prev {
                Format::Xades(opts) if opts.facturae => Format::Xades(opts),
                Format::Xades(opts) => Format::Xades(XadesOptions {
                    production_place: opts.production_place,
                    ..XadesOptions::facturae()
                }),
                _ => Format::Xades(XadesOptions::facturae()),
            },
            "enveloping" => match prev {
                Format::Xades(mut opts) => {
                    opts.mode = XmlMode::Enveloping;
                    opts.operation = SignOperation::Sign;
                    opts.facturae = false;
                    Format::Xades(opts)
                }
                other => Format::Xades(XadesOptions {
                    policy: other.policy().cloned(),
                    ..XadesOptions::new(XmlMode::Enveloping)
                }),
            },
            "internal" => match prev {
                Format::Xades(mut opts) => {
                    opts.mode = XmlMode::Detached;
                    opts.operation = SignOperation::Sign;
                    opts.facturae = false;
                    Format::Xades(opts)
                }
                other => Format::Xades(XadesOptions {
                    policy: other.policy().cloned(),
                    ..XadesOptions::new(XmlMode::Detached)
                }),
            },
            "asics-cades" => Format::Asic(AsicFormatOptions {
                policy: prev.policy().cloned(),
                ..AsicFormatOptions::new(AsicContainerKind::Simple, AsicSignatureFormat::Cades)
            }),
            "asics-xades" => Format::Asic(AsicFormatOptions {
                policy: prev.policy().cloned(),
                ..AsicFormatOptions::new(AsicContainerKind::Simple, AsicSignatureFormat::Xades)
            }),
            "asice-cades" => Format::Asic(AsicFormatOptions {
                policy: prev.policy().cloned(),
                ..AsicFormatOptions::new(AsicContainerKind::Extended, AsicSignatureFormat::Cades)
            }),
            "asice-xades" => Format::Asic(AsicFormatOptions {
                policy: prev.policy().cloned(),
                ..AsicFormatOptions::new(AsicContainerKind::Extended, AsicSignatureFormat::Xades)
            }),
            "jades-json" => Format::Jades(JadesFormatOptions {
                policy: prev.policy().cloned(),
                ..JadesFormatOptions::new(JadesSerialization::FlattenedJson)
            }),
            "jades-general-json" => Format::Jades(JadesFormatOptions {
                policy: prev.policy().cloned(),
                ..JadesFormatOptions::new(JadesSerialization::GeneralJson)
            }),
            "jades-compact" => Format::Jades(JadesFormatOptions {
                policy: prev.policy().cloned(),
                ..JadesFormatOptions::new(JadesSerialization::Compact)
            }),
            "cbades-attached" => Format::Cbades(CbadesFormatOptions {
                policy: prev.policy().cloned(),
                ..CbadesFormatOptions::new(false)
            }),
            "cbades-detached" => Format::Cbades(CbadesFormatOptions {
                policy: prev.policy().cloned(),
                ..CbadesFormatOptions::new(true)
            }),
            _ => Format::cades(ContentMode::Attached),
        };
        visible.set(false);
        blueprint.set(None);
        emit_format(format, on_format_change, next, false);
    };
    let format_value = match &current {
        Format::Pades(_) => "pades",
        Format::Cades(opts) if opts.operation == SignOperation::Cosign => "cosign-cades",
        Format::Cades(opts) if opts.operation == SignOperation::Countersign => "countersign-cades",
        Format::Cades(opts) if opts.mode == ContentMode::Attached => "attached",
        Format::Cades(_) => "detached",
        Format::Xades(opts) if opts.facturae => "facturae",
        Format::Xades(opts) if opts.operation == SignOperation::Cosign => "cosign-xades",
        Format::Xades(opts) if opts.operation == SignOperation::Countersign => "countersign-xades",
        Format::Xades(opts) if opts.mode == XmlMode::Enveloped => "xml",
        Format::Xades(opts) if opts.mode == XmlMode::Enveloping => "enveloping",
        Format::Xades(_) => "internal",
        Format::Asic(opts) => match (opts.kind, opts.signature_format) {
            (AsicContainerKind::Simple, AsicSignatureFormat::Cades) => "asics-cades",
            (AsicContainerKind::Simple, AsicSignatureFormat::Xades) => "asics-xades",
            (AsicContainerKind::Extended, AsicSignatureFormat::Cades) => "asice-cades",
            (AsicContainerKind::Extended, AsicSignatureFormat::Xades) => "asice-xades",
        },
        Format::Jades(opts) => match opts.serialization {
            JadesSerialization::FlattenedJson => "jades-json",
            JadesSerialization::GeneralJson => "jades-general-json",
            JadesSerialization::Compact => "jades-compact",
        },
        Format::Cbades(opts) => {
            if opts.detached {
                "cbades-detached"
            } else {
                "cbades-attached"
            }
        }
        _ => "attached",
    };
    let countersign_target = match &current {
        Format::Cades(opts) if opts.operation == SignOperation::Countersign => {
            Some(opts.countersign_target)
        }
        Format::Xades(opts) if opts.operation == SignOperation::Countersign => {
            Some(opts.countersign_target)
        }
        _ => None,
    };
    let is_facturae = matches!(&current, Format::Xades(opts) if opts.facturae);
    let facturae_role = match &current {
        Format::Xades(opts) if opts.facturae => opts
            .claimed_roles
            .first()
            .map(String::as_str)
            .unwrap_or("emisor")
            .to_owned(),
        _ => "emisor".to_owned(),
    };
    let age_policy_enabled = current
        .policy()
        .is_some_and(|p| p.oid() == Some("2.16.724.1.3.1.1.2.1.9"));
    let visible_description = if visible() {
        tr(
            es,
            "Arrastra la firma a la posición deseada. Puedes añadir varias o repetirla en todas las páginas.",
            "Drag the mark where you want it. You can add several or repeat it on all pages.",
        )
    } else {
        tr(
            es,
            "Sin marca visible: la firma digital queda integrada en el archivo PDF.",
            "No visible mark: the digital signature is embedded in the PDF file.",
        )
    }
    .to_owned();
    let review_label =
        next_label.unwrap_or_else(|| tr(es, "Revisar y firmar", "Review and sign").to_owned());
    rsx! {
        Card {
            h2 { {tr(es, "Configurar la firma", "Configure signature")} }
            if is_pades {
                Switch {
                    id: "sign-visible".to_owned(),
                    checked: visible(),
                    disabled: busy,
                    label: tr(es, "Firma visible en el PDF", "Visible signature on PDF").to_owned(),
                    description: visible_description,
                    on_change: move |checked| {
                        visible.set(checked);
                        if !checked {
                            blueprint.set(None);
                            let mut options = match format.peek().clone() {
                                Format::Pades(options) => options,
                                _ => PdfOptions::default(),
                            };
                            options.appearance = None;
                            options.deferred_pages.clear();
                            emit_format(format, on_format_change, Format::Pades(options), false);
                        } else {
                            let current = format.peek().clone();
                            emit_format(format, on_format_change, current, true);
                        }
                    },
                }
                if pdf_count > 1 {
                    if let Some(apply_all) = on_apply_all_pdfs {
                        div { class: "apply-all-bar",
                            if visible() {
                                Button {
                                    id: "sign-apply-all-pdfs",
                                    variant: ButtonVariant::Secondary,
                                    size: ButtonSize::Small,
                                    disabled: busy || blueprint().is_none(),
                                    onclick: move |_| {
                                        if let Some(bp) = blueprint.peek().clone() {
                                            apply_all.call(Some(bp));
                                        }
                                    },
                                    {tr(es, "Aplicar posición a todos los PDF", "Apply placement to all PDFs")} " ({pdf_count})"
                                }
                            } else {
                                Button {
                                    id: "sign-apply-all-pdfs",
                                    variant: ButtonVariant::Secondary,
                                    size: ButtonSize::Small,
                                    disabled: busy,
                                    onclick: move |_| apply_all.call(None),
                                    {tr(es, "Sin marca visible en todos los PDF", "Set invisible on all PDFs")} " ({pdf_count})"
                                }
                            }
                            if let Some(notice) = apply_notice {
                                span { class: "supporting-text apply-all-notice", role: "status", "{notice}" }
                            }
                        }
                    }
                }
                if visible() {
                    crate::pdf_placement::PdfPlacement {
                        document: document.clone(),
                        initial: appearance.clone(),
                        certificate: effective_certificate.clone(),
                        default_template: default_template.clone(),
                        pdf_password: pdf_password.clone(),
                        es,
                        on_change: move |appearance| {
                            let mut options = match format.peek().clone() {
                                Format::Pades(options) => options,
                                _ => PdfOptions::default(),
                            };
                            options.appearance = appearance;
                            options.deferred_pages.clear();
                            emit_format(format, on_format_change, Format::Pades(options), true);
                        },
                        on_blueprint: move |next| blueprint.set(next),
                    }
                }
                Collapsible {
                    title: tr(es, "Datos de la firma (opcional)", "Signature details (optional)").to_owned(),
                    label { class: "field-label", {tr(es, "Motivo", "Reason")}
                        Input {
                            id: "sign-pdf-reason",
                            value: "{pdf_reason}",
                            placeholder: tr(es, "Ej.: Aprobación del documento", "E.g. Document approval"),
                            maxlength: "{MAX_PDF_METADATA_BYTES}",
                            disabled: busy,
                            oninput: move |event: FormEvent| update_pdf_metadata(PdfMetadataField::Reason, event.value()),
                        }
                    }
                    label { class: "field-label", {tr(es, "Ubicación", "Location")}
                        Input {
                            id: "sign-pdf-location",
                            value: "{pdf_location}",
                            placeholder: tr(es, "Ej.: Madrid, España", "E.g. Madrid, Spain"),
                            maxlength: "{MAX_PDF_METADATA_BYTES}",
                            disabled: busy,
                            oninput: move |event: FormEvent| update_pdf_metadata(PdfMetadataField::Location, event.value()),
                        }
                    }
                    label { class: "field-label", {tr(es, "Contacto", "Contact")}
                        Input {
                            id: "sign-pdf-contact",
                            value: "{pdf_contact}",
                            placeholder: tr(es, "Ej.: nombre@ejemplo.es", "E.g. name@example.org"),
                            maxlength: "{MAX_PDF_METADATA_BYTES}",
                            disabled: busy,
                            oninput: move |event: FormEvent| update_pdf_metadata(PdfMetadataField::ContactInfo, event.value()),
                        }
                    }
                }
            } else {
                p { class: "supporting-text",
                    {tr(es, "Formato seleccionado:", "Selected format:")} " {current.label()}"
                }
            }
            Collapsible { title: tr(es, "Opciones avanzadas de formato y política", "Advanced format & policy options").to_owned(),
                label { class: "field-label", {tr(es, "Formato", "Format")}
                    select { id: "sign-format", class: "dx-input", disabled: busy, onchange: choose,
                        optgroup { label: "PDF",
                            option { value: "pades", selected: format_value == "pades", {tr(es, "PAdES — Firma estándar en PDF", "PAdES — Standard PDF signature")} }
                        }
                        optgroup { label: tr(es, "Cualquier archivo (CAdES)", "Any file (CAdES)"),
                            option { value: "attached", selected: format_value == "attached", {tr(es, "CAdES adjunto (.csig)", "Attached CAdES (.csig)")} }
                            option { value: "detached", selected: format_value == "detached", {tr(es, "CAdES separado (.csig)", "Detached CAdES (.csig)")} }
                            option { value: "cosign-cades", selected: format_value == "cosign-cades", {tr(es, "Cofirma CAdES (.csig)", "CAdES co-sign (.csig)")} }
                            option { value: "countersign-cades", selected: format_value == "countersign-cades", {tr(es, "Contrafirma CAdES (.csig)", "CAdES countersign (.csig)")} }
                        }
                        optgroup { label: tr(es, "XML y FacturaE (XAdES)", "XML & FacturaE (XAdES)"),
                            option { value: "xml", selected: format_value == "xml", {tr(es, "XAdES en el XML (.xsig)", "Enveloped XAdES (.xsig)")} }
                            option { value: "facturae", selected: format_value == "facturae", {tr(es, "FacturaE (XAdES, .xsig)", "FacturaE (XAdES, .xsig)")} }
                            option { value: "cosign-xades", selected: format_value == "cosign-xades", {tr(es, "Cofirma XAdES en XML (.xsig)", "XAdES co-sign (.xsig)")} }
                            option { value: "countersign-xades", selected: format_value == "countersign-xades", {tr(es, "Contrafirma XAdES (.xsig)", "XAdES countersign (.xsig)")} }
                            option { value: "enveloping", selected: format_value == "enveloping", {tr(es, "XAdES envolvente (.xsig)", "Enveloping XAdES (.xsig)")} }
                            option { value: "internal", selected: format_value == "internal", {tr(es, "XAdES separado interno (.xsig)", "Internally detached XAdES (.xsig)")} }
                        }
                        optgroup { label: tr(es, "Contenedores europeos (ASiC)", "European containers (ASiC)"),
                            option { value: "asics-cades", selected: format_value == "asics-cades", {tr(es, "ASiC-S (CAdES, .asics)", "ASiC-S (CAdES, .asics)")} }
                            option { value: "asics-xades", selected: format_value == "asics-xades", {tr(es, "ASiC-S (XAdES, .asics)", "ASiC-S (XAdES, .asics)")} }
                            option { value: "asice-cades", selected: format_value == "asice-cades", {tr(es, "ASiC-E (CAdES, .asice)", "ASiC-E (CAdES, .asice)")} }
                            option { value: "asice-xades", selected: format_value == "asice-xades", {tr(es, "ASiC-E (XAdES, .asice)", "ASiC-E (XAdES, .asice)")} }
                        }
                        optgroup { label: tr(es, "JSON y CBOR (JAdES / CB-AdES)", "JSON & CBOR (JAdES / CB-AdES)"),
                            option { value: "jades-json", selected: format_value == "jades-json", {tr(es, "JAdES JSON plano (.json)", "JAdES Flattened JSON (.json)")} }
                            option { value: "jades-general-json", selected: format_value == "jades-general-json", {tr(es, "JAdES JSON general (.json)", "JAdES General JSON (.json)")} }
                            option { value: "jades-compact", selected: format_value == "jades-compact", {tr(es, "JAdES compacto (.jws)", "JAdES Compact (.jws)")} }
                            option { value: "cbades-attached", selected: format_value == "cbades-attached", {tr(es, "CB-AdES adjunto (.cose)", "Attached CB-AdES (.cose)")} }
                            option { value: "cbades-detached", selected: format_value == "cbades-detached", {tr(es, "CB-AdES separado (.cose)", "Detached CB-AdES (.cose)")} }
                        }
                    }
                }
                if is_pades {
                    {
                        let cert_level = match &current {
                            Format::Pades(opts) => match opts.certification_level {
                                None => "none",
                                Some(firmica_signing::format::DocMdpPermission::NoChanges) => "p1",
                                Some(firmica_signing::format::DocMdpPermission::FormFillAndSign) => "p2",
                                Some(firmica_signing::format::DocMdpPermission::FormFillSignAndAnnotate) => "p3",
                            },
                            _ => "none",
                        };
                        rsx! {
                            label { class: "field-label", {tr(es, "Nivel de certificación PDF (DocMDP)", "PDF certification level (DocMDP)")}
                                select {
                                    id: "sign-pdf-docmdp",
                                    class: "dx-input",
                                    disabled: busy,
                                    onchange: move |event: FormEvent| {
                                        let lvl = match event.value().as_str() {
                                            "p1" => Some(firmica_signing::format::DocMdpPermission::NoChanges),
                                            "p2" => Some(firmica_signing::format::DocMdpPermission::FormFillAndSign),
                                            "p3" => Some(firmica_signing::format::DocMdpPermission::FormFillSignAndAnnotate),
                                            _ => None,
                                        };
                                        if let Format::Pades(mut opts) = format.peek().clone() {
                                            opts.certification_level = lvl;
                                            emit_format(format, on_format_change, Format::Pades(opts), visible());
                                        }
                                    },
                                    option { value: "none", selected: cert_level == "none", {tr(es, "Firma de aprobación estándar", "Standard approval signature")} }
                                    option { value: "p1", selected: cert_level == "p1", {tr(es, "Certificar: sin cambios permitidos (/P 1)", "Certify: no changes allowed (/P 1)")} }
                                    option { value: "p2", selected: cert_level == "p2", {tr(es, "Certificar: formularios y firmas (/P 2)", "Certify: form filling & signing (/P 2)")} }
                                    option { value: "p3", selected: cert_level == "p3", {tr(es, "Certificar: formularios, firmas y notas (/P 3)", "Certify: forms, signing & annotations (/P 3)")} }
                                }
                            }
                        }
                    }
                }
                if let Some(target) = countersign_target {
                    label { class: "field-label", {tr(es, "Objetivo de contrafirma", "Countersignature target")}
                        select {
                            id: "sign-countersign-target",
                            class: "dx-input",
                            disabled: busy,
                            onchange: move |event: FormEvent| {
                                let next_target = match event.value().as_str() {
                                    "tree" => CountersignTarget::Tree,
                                    _ => CountersignTarget::Leafs,
                                };
                                let mut next = format.peek().clone();
                                match &mut next {
                                    Format::Cades(opts) => opts.countersign_target = next_target,
                                    Format::Xades(opts) => opts.countersign_target = next_target,
                                    Format::Pades(_) | Format::Asic(_) | Format::Jades(_) | _ => {}
                                }
                                emit_format(format, on_format_change, next, visible());
                            },
                            option {
                                value: "leafs",
                                selected: target == CountersignTarget::Leafs,
                                {tr(es, "Solo nodos hoja (leafs)", "Leaf nodes only (leafs)")}
                            }
                            option {
                                value: "tree",
                                selected: target == CountersignTarget::Tree,
                                {tr(es, "Todo el árbol (tree)", "Full signature tree (tree)")}
                            }
                        }
                    }
                }
                if is_facturae {
                    label { class: "field-label", {tr(es, "Rol FacturaE", "FacturaE role")}
                        select {
                            id: "sign-facturae-role",
                            class: "dx-input",
                            disabled: busy,
                            onchange: move |event: FormEvent| {
                                let role = match event.value().as_str() {
                                    "receptor" => "receptor",
                                    "tercero" => "tercero",
                                    _ => "emisor",
                                };
                                if let Format::Xades(mut opts) = format.peek().clone() {
                                    opts.claimed_roles = vec![role.to_owned()];
                                    emit_format(format, on_format_change, Format::Xades(opts), visible());
                                }
                            },
                            option { value: "emisor", selected: facturae_role == "emisor", {tr(es, "Emisor (proveedor)", "Supplier (emisor)")} }
                            option { value: "receptor", selected: facturae_role == "receptor", {tr(es, "Receptor (cliente)", "Customer (receptor)")} }
                            option { value: "tercero", selected: facturae_role == "tercero", {tr(es, "Tercero", "Third party (tercero)")} }
                        }
                    }
                } else {
                    Switch {
                        id: "sign-age-policy".to_owned(),
                        checked: age_policy_enabled,
                        disabled: busy,
                        label: tr(es, "Incluir Política de Firma AGE v1.9", "Include Spanish AGE v1.9 Signature Policy").to_owned(),
                        description: tr(
                            es,
                            "Añade el identificador de política oficial de la Administración General del Estado (EPES) sin conexión.",
                            "Embeds the official Spanish AGE v1.9 policy identifier (EPES) offline.",
                        )
                        .to_owned(),
                        on_change: move |checked: bool| {
                            let policy = checked.then(SignaturePolicy::age_19);
                            let mut next = format.peek().clone();
                            match &mut next {
                                Format::Pades(opts) => opts.policy = policy,
                                Format::Cades(opts) => opts.policy = policy,
                                Format::Xades(opts) => opts.policy = policy,
                                Format::Asic(opts) => opts.policy = policy,
                                Format::Jades(opts) => opts.policy = policy,
                                Format::Cbades(opts) => opts.policy = policy,
                                _ => {}
                            }
                            emit_format(format, on_format_change, next, visible());
                        },
                    }
                }
            }
            div { class: "actions",
                Button {
                    id: "sign-prepare",
                    variant: ButtonVariant::Primary,
                    disabled: busy || next_disabled || (is_pades && visible() && appearance.is_none()),
                    onclick: on_next,
                    "{review_label}"
                    AppIcon { icon: Icon::Next }
                }
            }
        }
    }
}

/// Concise localized summary of a PDF signature's visible placement, or `None` for non-PDF formats.
pub fn appearance_summary(format: &Format, es: bool) -> Option<String> {
    let Format::Pades(options) = format else {
        return None;
    };
    Some(if let Some(appearance) = &options.appearance {
        let pages = appearance.page_numbers();
        let count = appearance.placements.len();
        let mut base = if pages.len() == 1 && count == 1 {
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
        };
        if appearance.style.rotation != 0 {
            base.push_str(&format!(" · {}°", appearance.style.rotation));
        }
        base
    } else {
        tr(es, "Invisible", "Invisible").to_owned()
    })
}

#[derive(Clone, Copy)]
enum PdfMetadataField {
    Reason,
    Location,
    ContactInfo,
}

fn sanitize_pdf_metadata(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut bounded = String::new();
    for ch in trimmed.chars() {
        if bounded.len() + ch.len_utf8() > MAX_PDF_METADATA_BYTES {
            break;
        }
        bounded.push(ch);
    }
    (!bounded.is_empty()).then_some(bounded)
}

fn utf8_xml_head(bytes: &[u8]) -> Option<&str> {
    let prefix = &bytes[..bytes.len().min(4096)];
    let text = match std::str::from_utf8(prefix) {
        Ok(s) => s,
        Err(err) => std::str::from_utf8(&prefix[..err.valid_up_to()]).ok()?,
    };
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    trimmed.starts_with('<').then_some(trimmed)
}

fn emit_format(
    mut format: Signal<Format>,
    on_format_change: Option<EventHandler<(Format, bool)>>,
    next: Format,
    visible_on: bool,
) {
    let incomplete =
        matches!(&next, Format::Pades(options) if visible_on && options.appearance.is_none());
    format.set(next.clone());
    if let Some(handler) = on_format_change {
        handler.call((next, incomplete));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_invisible_pdf_or_attached_cms() {
        for (name, bytes) in [
            ("document.PDF", b"pdf fixture".as_slice()),
            ("document", b"%PDF-1.7".as_slice()),
        ] {
            let input = SelectedDocument::new(name.into(), bytes.to_vec());
            assert!(matches!(
                input.default_format(),
                Format::Pades(PdfOptions {
                    appearance: None,
                    ..
                })
            ));
            assert_eq!(
                input.clone().into_signing_input(),
                (name.into(), bytes.to_vec())
            );
            assert_eq!(input.bytes(), bytes);
        }
        let input = SelectedDocument::new("document.xml".into(), b"<doc/>".to_vec());
        assert_eq!(input.default_format(), Format::cades(ContentMode::Attached));

        // Spanish FacturaE XML invoice auto-selects FacturaE 3.1.
        let invoice = SelectedDocument::new(
            "factura.xml".into(),
            br#"<?xml version="1.0" encoding="UTF-8"?><fe:Facturae xmlns:fe="http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml"></fe:Facturae>"#.to_vec(),
        );
        assert_eq!(
            invoice.default_format(),
            Format::Xades(XadesOptions::facturae())
        );

        // Already-signed XML auto-selects XAdES co-sign (enveloped).
        let signed_xml = SelectedDocument::new(
            "firmado.xsig".into(),
            br#"<doc><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></doc>"#.to_vec(),
        );
        assert_eq!(
            signed_xml.default_format(),
            Format::Xades(XadesOptions {
                operation: SignOperation::Cosign,
                ..XadesOptions::new(XmlMode::Enveloped)
            })
        );

        // Already-signed CMS (.csig) auto-selects CAdES co-sign.
        let signed_cms = SelectedDocument::new("firmado.csig".into(), vec![0x30, 0x82, 0x01, 0x00]);
        assert_eq!(
            signed_cms.default_format(),
            Format::Cades(CadesOptions {
                operation: SignOperation::Cosign,
                ..CadesOptions::new(ContentMode::Attached)
            })
        );
    }

    #[test]
    fn signing_steps_place_certificate_before_signature() {
        assert_eq!(SigningStep::Document.previous(), None);
        assert_eq!(
            SigningStep::Certificate.previous(),
            Some(SigningStep::Document)
        );
        assert_eq!(
            SigningStep::Signature.previous(),
            Some(SigningStep::Certificate)
        );
        assert_eq!(SigningStep::Review.previous(), Some(SigningStep::Signature));
    }

    #[test]
    fn asic_and_jades_formats_report_expected_extensions_and_labels() {
        let asics_cades = Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Cades);
        assert_eq!(asics_cades.extension(), "asics");
        assert!(asics_cades.label().contains("ASiC-S"));

        let asice_xades = Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Xades);
        assert_eq!(asice_xades.extension(), "asice");
        assert!(asice_xades.label().contains("ASiC-E"));

        let jades_json = Format::jades(JadesSerialization::FlattenedJson);
        assert_eq!(jades_json.extension(), "json");
        assert!(jades_json.label().contains("JAdES"));

        let jades_compact = Format::jades(JadesSerialization::Compact);
        assert_eq!(jades_compact.extension(), "jws");
        assert!(jades_compact.label().contains("Compact"));
    }
}
