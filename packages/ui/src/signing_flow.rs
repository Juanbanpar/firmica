use crate::{tr, AppIcon, Button, ButtonVariant, Card, CheckField, Icon, Item};
use dioxus::prelude::*;
use firmica_signing::format::{ContentMode, Format, PdfOptions, XmlMode};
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

    fn is_pdf(&self) -> bool {
        self.bytes.starts_with(b"%PDF-") || self.name.to_ascii_lowercase().ends_with(".pdf")
    }

    /// Prefer an in-document signature for PDFs and an attached signature elsewhere.
    pub fn default_format(&self) -> Format {
        if self.is_pdf() {
            Format::Pades(PdfOptions::default())
        } else {
            Format::Cades(ContentMode::Attached)
        }
    }

    /// Move the snapshot into an owned input for the signing engine.
    pub fn into_signing_input(self) -> (String, Vec<u8>) {
        (self.name, self.bytes.to_vec())
    }
}

/// The local signing screen. A pending review owns the transition into Review.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SigningStep {
    Document,
    Signature,
    Certificate,
    Review,
}

impl SigningStep {
    /// Return the preceding step, when one exists.
    pub fn previous(self) -> Option<Self> {
        match self {
            Self::Document => None,
            Self::Signature => Some(Self::Document),
            Self::Certificate => Some(Self::Signature),
            Self::Review => Some(Self::Certificate),
        }
    }

    fn title(self, es: bool) -> &'static str {
        match self {
            Self::Document => tr(es, "Documento", "Document"),
            Self::Signature => tr(es, "Firma", "Signature"),
            Self::Certificate => tr(es, "Certificado", "Certificate"),
            Self::Review => tr(es, "Revisar y firmar", "Review and sign"),
        }
    }
}

/// Present the current signing step and keep the selected document in view.
#[component]
pub fn SigningLayout(
    step: SigningStep,
    es: bool,
    document: Option<(String, usize)>,
    #[props(default)] mobile: bool,
    #[props(default)] finished: bool,
    busy: bool,
    on_back: EventHandler<MouseEvent>,
    on_close_review: Option<EventHandler<MouseEvent>>,
    children: Element,
) -> Element {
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
        SigningStep::Signature,
        SigningStep::Certificate,
        SigningStep::Review,
    ];
    let layout = if document.is_some()
        && matches!(step, SigningStep::Signature | SigningStep::Certificate)
    {
        "signing-layout has-document"
    } else {
        "signing-layout"
    };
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
                        aria_label: tr(es, "Atrás", "Back"),
                        AppIcon { icon: Icon::Back }
                    }
                } else if let Some(close) = on_close_review.filter(|_| step == SigningStep::Review && !finished) {
                    Button { class: "workflow-back", variant: ButtonVariant::Ghost, disabled: busy, onclick: close, "data-native-back": "true",
                        aria_label: tr(es, "Cancelar revisión", "Cancel review"),
                        AppIcon { icon: Icon::Back }
                    }
                }
                h1 { if finished { {tr(es, "Resultado", "Result")} } else { {step.title(es)} } }
            }
            if !finished {
                p { class: "mobile-progress",
                    {tr(es, "Paso", "Step")} " {number} " {tr(es, "de", "of")} " 4"
                }
            }
        } else if !mobile && !finished {
            ol { class: "signing-steps", role: "list", aria_label: tr(es, "Pasos de la firma", "Signing steps"),
                for item in labels {
                    li { aria_current: (item == step).then_some("step"), {item.title(es)} }
                }
            }
        }
        div { class: layout,
            if let Some((name, size)) = document {
                if step != SigningStep::Document && step != SigningStep::Review {
                    aside { class: "selected-document", aria_label: tr(es, "Documento seleccionado", "Selected document"),
                        Item { label: name, icon: Icon::Document, description: format!("{size} bytes") }
                    }
                }
            }
            div { class: "signing-content",
                {children}
                if back && !mobile {
                    Button { variant: ButtonVariant::Ghost, disabled: busy, onclick: on_back,
                        AppIcon { icon: Icon::Back }
                        {tr(es, "Atrás", "Back")}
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
    rsx! {
        Card { class: "result-card",
            span { class: "entry-icon", AppIcon { icon: Icon::Done } }
            h2 { role: "status", {tr(es, "Firma guardada", "Signature saved")} }
            if let Some(output) = output { p { class: "wrap-value", "{output}" } }
            div { class: "actions",
                if let Some(open) = on_open {
                    Button { onclick: open, {tr(es, "Abrir copia firmada", "Open signed copy")} }
                }
                if let Some(share) = on_share {
                    Button { onclick: share, {tr(es, "Compartir…", "Share…")} }
                }
                if let Some(verify) = on_verify {
                    Button { variant: ButtonVariant::Primary, onclick: verify,
                        {tr(es, "Verificar este archivo", "Verify this file")}
                    }
                }
                Button { variant: if on_verify.is_some() { ButtonVariant::Ghost } else { ButtonVariant::Primary },
                    onclick: on_reset, "data-native-back": "true", {tr(es, "Listo", "Done")}
                }
            }
            if action_error {
                p { role: "alert", {tr(es, "No se pudo acceder a la copia firmada.", "Could not access the signed copy.")} }
            }
        }
    }
}

/// Button for a user's deliberate transition to the next signing step.
#[component]
pub fn ContinueSigning(es: bool, disabled: bool, onclick: EventHandler<MouseEvent>) -> Element {
    rsx! {
        Button { variant: ButtonVariant::Primary, disabled, onclick,
            {tr(es, "Continuar", "Continue")}
        }
    }
}

/// Choose a local signature format and optionally position its PDF appearance.
#[component]
pub fn SignatureStep(
    document: SelectedDocument,
    mut format: Signal<Format>,
    es: bool,
    #[props(default)] desktop: bool,
    on_next: EventHandler<MouseEvent>,
) -> Element {
    let current = format();
    let mut visible =
        use_signal(|| matches!(&current, Format::Pades(options) if options.appearance.is_some()));
    let is_pades = matches!(current, Format::Pades(_));
    let appearance = match &current {
        Format::Pades(options) => options.appearance.clone(),
        _ => None,
    };
    let choose = move |event: FormEvent| {
        let next = match event.value().as_str() {
            "pades" => Format::Pades(PdfOptions::default()),
            "detached" => Format::Cades(ContentMode::Detached),
            "xml" => Format::Xades(XmlMode::Enveloped),
            "enveloping" if desktop => Format::Xades(XmlMode::Enveloping),
            "internal" if desktop => Format::Xades(XmlMode::Detached),
            _ => Format::Cades(ContentMode::Attached),
        };
        visible.set(false);
        format.set(next);
    };
    let format_value = match current {
        Format::Pades(_) => "pades",
        Format::Cades(ContentMode::Attached) => "attached",
        Format::Cades(ContentMode::Detached) => "detached",
        Format::Xades(XmlMode::Enveloped) => "xml",
        Format::Xades(XmlMode::Enveloping) => "enveloping",
        Format::Xades(XmlMode::Detached) => "internal",
    };
    rsx! {
        Card {
            h2 { {tr(es, "Elige la firma", "Choose the signature")} }
            if is_pades {
                p { class: "supporting-text",
                    if visible() { {tr(es, "Coloca la firma sobre una página del PDF.", "Place the signature on a page of the PDF.")} }
                    else { {tr(es, "La firma digital se añade al PDF sin marcas visibles en la página.", "The PDF is digitally signed without adding a visible mark to the page.")} }
                }
                CheckField { id: "sign-visible".to_owned(), checked: visible(),
                    on_change: move |checked| {
                        visible.set(checked);
                        if !checked {
                            format.set(Format::Pades(PdfOptions::default()));
                        }
                    },
                    {tr(es, "Firma visible", "Visible signature")}
                }
                if visible() {
                    crate::pdf_placement::PdfPlacement {
                        document: document.clone(), initial: appearance.clone(), es,
                        on_change: move |appearance| format.set(Format::Pades(PdfOptions { appearance })),
                    }
                }
            } else {
                p { class: "supporting-text", "{current.label()}" }
            }
            details { class: "signing-options",
                summary { {tr(es, "Opciones de formato avanzadas", "Advanced format options")} }
                label { class: "field-label", {tr(es, "Formato", "Format")}
                    select { id: "sign-format", class: "dx-input", onchange: choose,
                        option { value: "pades", selected: format_value == "pades", "PAdES" }
                        option { value: "attached", selected: format_value == "attached", {tr(es, "CAdES adjunto", "Attached CAdES")} }
                        option { value: "detached", selected: format_value == "detached", {tr(es, "CAdES separado", "Detached CAdES")} }
                        option { value: "xml", selected: format_value == "xml", {tr(es, "XAdES (en el XML)", "XAdES (enveloped)")} }
                        if desktop {
                            option { value: "enveloping", selected: format_value == "enveloping", {tr(es, "XAdES (envolvente)", "XAdES (enveloping)")} }
                            option { value: "internal", selected: format_value == "internal", {tr(es, "XAdES (separado interno)", "XAdES (internally detached)")} }
                        }
                    }
                }
            }
            Button { variant: ButtonVariant::Primary, disabled: is_pades && visible() && appearance.is_none(), onclick: on_next,
                {tr(es, "Elegir certificado", "Choose certificate")}
                AppIcon { icon: Icon::Next }
            }
        }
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
                Format::Pades(PdfOptions { appearance: None })
            ));
            assert_eq!(
                input.clone().into_signing_input(),
                (name.into(), bytes.to_vec())
            );
            assert_eq!(input.bytes(), bytes);
        }
        let input = SelectedDocument::new("document.xml".into(), b"<doc/>".to_vec());
        assert_eq!(input.default_format(), Format::Cades(ContentMode::Attached));
    }
}
