use crate::{
    tr, use_spanish, Button, ButtonVariant, Card, Icon, Item, PageHeading, SelectedDocument,
};
use dioxus::prelude::*;
use firmica_core::verification::{self, DocumentSignature, Verification};
use firmica_signing::verification::Integrity;

/// One-shot handoff of the signed copy from the result screen to Verify.
#[derive(Clone, Copy)]
pub struct VerificationInput(pub Signal<Option<SelectedDocument>>);

/// Access the application-local handoff slot.
pub fn use_verification_input() -> Signal<Option<SelectedDocument>> {
    use_context::<VerificationInput>().0
}

/// A platform document-picker request scoped to the current Verify screen.
pub type DocumentPicker =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<SelectedDocument>, ()>>>>;

/// Read-only verification UI. The host supplies its document picker.
#[component]
pub fn VerificationPage(on_pick: Callback<usize, DocumentPicker>) -> Element {
    let es = use_spanish();
    let mut incoming = use_verification_input();
    let mut signed = use_signal(|| None::<SelectedDocument>);
    let mut result = use_signal(|| None::<Verification>);
    let mut detached = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| false);
    let mut start = move |input: SelectedDocument, original: Option<SelectedDocument>| {
        busy.set(true);
        error.set(false);
        result.set(None);
        if original.is_none() {
            detached.set(false);
        }
        signed.set(Some(input.clone()));
        let (send, receive) = async_channel::bounded(1);
        let started = std::thread::Builder::new()
            .name("signature-verification".into())
            .spawn(move || {
                let checked = verification::verify(
                    input.bytes(),
                    original.as_ref().map(SelectedDocument::bytes),
                );
                let _ = send.try_send(checked);
            });
        if started.is_err() {
            busy.set(false);
            error.set(true);
            return;
        }
        spawn(async move {
            match receive.recv().await {
                Ok(checked) => {
                    if checked == Verification::NeedsOriginal {
                        detached.set(true);
                    }
                    result.set(Some(checked));
                }
                Err(_) => error.set(true),
            }
            busy.set(false);
        });
    };
    use_effect(move || {
        if incoming.read().is_some() {
            let input = incoming.write().take();
            if let Some(input) = input {
                start(input, None);
            }
        }
    });
    let mut choose = move |original: bool| {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        error.set(false);
        spawn(async move {
            let limit = if original {
                verification::MAX_ORIGINAL_BYTES
            } else {
                verification::MAX_SIGNED_DOCUMENT_BYTES
            };
            match on_pick.call(limit).await {
                Ok(Some(input)) if original => {
                    let current = signed.peek().clone();
                    if let Some(current) = current {
                        start(current, Some(input));
                        return;
                    }
                }
                Ok(Some(input)) => {
                    start(input, None);
                    return;
                }
                Ok(None) => (),
                Err(()) => error.set(true),
            }
            busy.set(false);
        });
    };
    let current = signed.read();
    let checked = result.read();
    rsx! {
        main { class: "page verification-page",
            PageHeading { title: tr(es, "Verificar una firma", "Verify a signature").to_owned() }
            Card { class: "verification-entry",
                if let Some(file) = current.as_ref() {
                    Item { label: file.name().to_owned(), icon: Icon::Document }
                } else {
                    h2 { {tr(es, "Elige un archivo firmado", "Choose a signed file")} }
                }
                p { class: "supporting-text",
                    {tr(es, "Comprueba firmas PDF, CAdES y XAdES en este dispositivo.", "Check PDF, CAdES and XAdES signatures on this device.")}
                }
                Button { variant: ButtonVariant::Primary, disabled: busy(), onclick: move |_| choose(false),
                    if current.is_some() { {tr(es, "Elegir otro archivo…", "Choose another file…")} }
                    else { {tr(es, "Elegir archivo…", "Choose file…")} }
                }
                if busy() { p { role: "status", {tr(es, "Comprobando…", "Checking…")} } }
                if error() { p { role: "alert", {tr(es, "No se pudo leer el archivo. Prueba con una copia local dentro del límite de tamaño.", "Could not read the file. Try a local copy within the size limit.")} } }
            }
            if detached() {
                Card {
                    h2 {
                        if matches!(checked.as_ref(), Some(Verification::NeedsOriginal)) {
                            {tr(es, "Se necesita el documento original", "Original document required")}
                        } else { {tr(es, "Firma separada", "Detached signature")} }
                    }
                    p { {tr(es, "Selecciona el archivo exacto que se firmó.", "Select the exact file that was signed.")} }
                    Button { disabled: busy(), onclick: move |_| choose(true),
                        {tr(es, "Elegir original…", "Choose original…")}
                    }
                }
            }
            match checked.as_ref() {
                Some(Verification::Unsigned) => rsx! { Card { h2 { role: "status", {tr(es, "Archivo sin firmas digitales", "No digital signatures found")} } } },
                Some(Verification::Invalid) => rsx! { Card { h2 { role: "status", {tr(es, "Archivo o firma dañados", "Invalid file or signature")} } } },
                Some(Verification::Unsupported) => rsx! { Card { h2 { role: "status", {tr(es, "Formato no compatible", "Unsupported format")} } } },
                Some(Verification::Signatures(checks)) => rsx! {
                    section { class: "verification-results", aria_live: "polite",
                        for (index, signature) in checks.iter().enumerate() {
                            SignatureResult { key: "{index}", es, signature: signature.clone() }
                        }
                    }
                },
                Some(Verification::NeedsOriginal) | None => VNode::empty(),
            }
        }
    }
}

#[component]
fn SignatureResult(es: bool, signature: DocumentSignature) -> Element {
    let status = match (signature.check.status, signature.later_pdf_revision) {
        (Integrity::Valid, Some(_)) => tr(
            es,
            "Firma íntegra para su revisión",
            "Signature intact for its revision",
        ),
        (Integrity::Valid, None) => tr(
            es,
            "Integridad de la firma comprobada",
            "Signature integrity confirmed",
        ),
        (Integrity::Invalid, _) => tr(es, "Firma no válida", "Invalid signature"),
        (Integrity::Unsupported, _) => tr(es, "Firma no compatible", "Unsupported signature"),
    };
    rsx! {
        Card { class: "verification-signature",
            h2 { "{status}" }
            dl { class: "details",
                if let Some(subject) = signature.check.subject { dt { {tr(es, "Titular del certificado", "Certificate holder")} } dd { class: "wrap-value", "{subject}" } }
                if let Some(issuer) = signature.check.issuer { dt { {tr(es, "Emisor del certificado", "Certificate issuer")} } dd { class: "wrap-value", "{issuer}" } }
                if let Some(later) = signature.later_pdf_revision {
                    dt { {tr(es, "Cobertura", "Coverage")} }
                    dd {
                        if later { {tr(es, "Hay contenido posterior a la revisión firmada.", "The file contains content after the signed revision.")} }
                        else { {tr(es, "La firma cubre la revisión actual.", "The signature covers the current revision.")} }
                    }
                }
                for label in [
                    tr(es, "Confianza del certificado", "Certificate trust"),
                    tr(es, "Revocación", "Revocation"),
                    tr(es, "Sello de tiempo", "Trusted timestamp"),
                ] {
                    dt { {label} }
                    dd { {tr(es, "Sin comprobar", "Unchecked")} }
                }
            }
        }
    }
}
