use crate::{
    tr, use_spanish, Alert, AlertVariant, Badge, BadgeVariant, Button, ButtonVariant, Card, Icon,
    Item, PageHeading, SelectedDocument,
};
use dioxus::{html::HasFileData, prelude::*};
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

/// Read-only verification UI. The host supplies its document picker and optional file-drop reader.
#[component]
pub fn VerificationPage(
    on_pick: Callback<usize, DocumentPicker>,
    on_drop_file: Option<Callback<(std::path::PathBuf, usize), DocumentPicker>>,
    native_drop: Option<Signal<Option<std::path::PathBuf>>>,
) -> Element {
    let es = use_spanish();
    let mut incoming = use_verification_input();
    let mut signed = use_signal(|| None::<SelectedDocument>);
    let mut result = use_signal(|| None::<Verification>);
    let mut detached = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| false);
    let mut drop_active = use_signal(|| false);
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
    let read_drop = EventHandler::new(move |path| {
        let Some(drop_reader) = on_drop_file else {
            return;
        };
        if *busy.peek() {
            return;
        }
        busy.set(true);
        error.set(false);
        spawn(async move {
            match drop_reader
                .call((path, verification::MAX_SIGNED_DOCUMENT_BYTES))
                .await
            {
                Ok(Some(input)) => {
                    start(input, None);
                    return;
                }
                Ok(None) => (),
                Err(()) => error.set(true),
            }
            busy.set(false);
        });
    });
    use_effect(move || {
        if let Some(mut slot) = native_drop {
            if slot.read().is_some() {
                let path = slot.write().take();
                if let Some(path) = path {
                    read_drop.call(path);
                }
            }
        }
    });
    let current = signed.read();
    let checked = result.read();
    let supports_drop = on_drop_file.is_some();
    rsx! {
        main { class: "page verification-page",
            PageHeading {
                title: tr(es, "Verificar firma", "Verify signature").to_owned(),
                subtitle: tr(es, "Comprueba la integridad de firmas PDF, CAdES y XAdES sin salir del dispositivo.", "Check PDF, CAdES and XAdES signature integrity offline.").to_owned(),
            }
            Card {
                id: "verify-drop-zone",
                class: if supports_drop { "verification-entry drop-zone".to_owned() } else { "verification-entry".to_owned() },
                "data-drop-active": if drop_active() { "true" } else { "false" },
                ondragover: move |event: DragEvent| {
                    if supports_drop {
                        event.prevent_default();
                        if !busy() && !*drop_active.peek() {
                            drop_active.set(true);
                        }
                    }
                },
                ondragleave: move |_| drop_active.set(false),
                ondrop: move |event: DragEvent| {
                    if supports_drop {
                        event.prevent_default();
                        drop_active.set(false);
                        if let Some(file) = event.files().into_iter().next() {
                            read_drop.call(file.path());
                        }
                    }
                },
                if let Some(file) = current.as_ref() {
                    Item { label: file.name().to_owned(), icon: Icon::Document, description: crate::format_bytes(file.bytes().len()) }
                } else {
                    h2 {
                        if supports_drop { {tr(es, "Elige o arrastra un archivo firmado", "Choose or drop a signed file")} }
                        else { {tr(es, "Elige un archivo firmado", "Choose a signed file")} }
                    }
                }
                Button { variant: ButtonVariant::Primary, disabled: busy(), onclick: move |_| choose(false),
                    if current.is_some() { {tr(es, "Elegir otro archivo…", "Choose another file…")} }
                    else { {tr(es, "Elegir archivo…", "Choose file…")} }
                }
                if busy() { Alert { variant: AlertVariant::Info, {tr(es, "Comprobando firma…", "Checking signature…")} } }
                if error() { Alert { variant: AlertVariant::Destructive, {tr(es, "No se pudo leer el archivo.", "Could not read the file.")} } }
            }
            if detached() {
                Card {
                    h2 { {tr(es, "Se necesita el documento original", "Original document required")} }
                    p { class: "supporting-text", {tr(es, "Esta firma va separada del archivo. Selecciona el documento exacto que se firmó.", "This signature is detached. Select the exact file that was signed.")} }
                    Button { disabled: busy(), onclick: move |_| choose(true),
                        {tr(es, "Elegir original…", "Choose original…")}
                    }
                }
            }
            match checked.as_ref() {
                Some(Verification::Unsigned) => rsx! {
                    Alert { variant: AlertVariant::Info, {tr(es, "No se encontraron firmas digitales en este archivo.", "No digital signatures found in this file.")} }
                },
                Some(Verification::Invalid) => rsx! {
                    Alert { variant: AlertVariant::Destructive, {tr(es, "El archivo o la firma están dañados.", "The file or signature is invalid.")} }
                },
                Some(Verification::Unsupported) => rsx! {
                    Alert { variant: AlertVariant::Warning, {tr(es, "Formato no compatible con la verificación local.", "Unsupported format for local verification.")} }
                },
                Some(Verification::Signatures(checks)) => rsx! {
                    section { class: "verification-results", aria_live: "polite",
                        for (index, signature) in checks.iter().enumerate() {
                            SignatureResult { key: "{index}", es, signature: signature.clone() }
                        }
                        Alert { variant: AlertVariant::Info,
                            {tr(es, "Comprobación local de integridad: no verifica cadena de confianza, revocación ni sello de tiempo.", "Local integrity check only: certificate trust chain, revocation and timestamps are not checked.")}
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
    let (status, badge_variant) = match (signature.check.status, signature.later_pdf_revision) {
        (Integrity::Valid, Some(true)) => (
            tr(
                es,
                "Íntegra (con cambios posteriores)",
                "Intact (later changes exist)",
            ),
            BadgeVariant::Warning,
        ),
        (Integrity::Valid, _) => (
            tr(es, "Firma íntegra", "Signature intact"),
            BadgeVariant::Success,
        ),
        (Integrity::Invalid, _) => (
            tr(es, "Firma no válida", "Invalid signature"),
            BadgeVariant::Destructive,
        ),
        (Integrity::Unsupported, _) => (
            tr(es, "Firma no compatible", "Unsupported signature"),
            BadgeVariant::Secondary,
        ),
    };
    rsx! {
        Card { class: "verification-signature",
            div { class: "card-header-row",
                h2 { "{status}" }
                Badge { variant: badge_variant, "{status}" }
            }
            dl { class: "details",
                if let Some(subject) = signature.check.subject { dt { {tr(es, "Titular", "Holder")} } dd { class: "wrap-value", "{subject}" } }
                if let Some(issuer) = signature.check.issuer { dt { {tr(es, "Emisor", "Issuer")} } dd { class: "wrap-value", "{issuer}" } }
                if let Some(later) = signature.later_pdf_revision {
                    dt { {tr(es, "Cobertura", "Coverage")} }
                    dd {
                        if later { {tr(es, "Hay contenido añadido tras esta firma.", "Content was added after this signature.")} }
                        else { {tr(es, "Cubre la versión actual del PDF.", "Covers the current PDF version.")} }
                    }
                }
            }
        }
    }
}
