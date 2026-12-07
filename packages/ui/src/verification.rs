use crate::{
    algorithm_name, tr, use_spanish, Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button,
    ButtonSize, ButtonVariant, Card, Collapsible, Icon, Item, PageHeading, SelectedDocument,
};
use dioxus::{html::HasFileData, prelude::*};
use firmica_core::verification::{self, DocumentSignature, Verification};
use firmica_signing::verification::Integrity;
use std::fmt::Write as _;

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
    let mut copied = use_signal(|| false);
    let mut start = move |input: SelectedDocument, original: Option<SelectedDocument>| {
        busy.set(true);
        error.set(false);
        copied.set(false);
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
                Some(Verification::Signatures(checks)) => {
                    let report = format_verification_summary(
                        current.as_ref().map(|file| file.name()).unwrap_or(""),
                        checks,
                        es,
                    );
                    rsx! {
                        section { class: "verification-results", aria_live: "polite",
                            div { class: "actions",
                                Button {
                                    variant: ButtonVariant::Outline,
                                    size: ButtonSize::Small,
                                    onclick: move |_| {
                                        let script = format!(
                                            "navigator.clipboard?.writeText({})",
                                            js_string_literal(&report)
                                        );
                                        let _ = document::eval(&script);
                                        copied.set(true);
                                    },
                                    AppIcon { icon: Icon::Copy }
                                    if copied() {
                                        {tr(es, "Resumen copiado", "Summary copied")}
                                    } else {
                                        {tr(es, "Copiar resumen", "Copy summary")}
                                    }
                                }
                            }
                            for (index, signature) in checks.iter().enumerate() {
                                SignatureResult { key: "{index}", es, signature: signature.clone() }
                            }
                            Alert { variant: AlertVariant::Info,
                                {tr(es, "Comprobación local de integridad: no verifica cadena de confianza (ni de la TSA), revocación ni cualificación legal.", "Local integrity check only: certificate/TSA trust chain, revocation and legal qualification are not checked.")}
                            }
                        }
                    }
                }
                Some(Verification::NeedsOriginal) | None => VNode::empty(),
            }
        }
    }
}

fn policy_display(raw: &str, es: bool) -> String {
    let normalized = raw
        .strip_prefix("urn:oid:")
        .or_else(|| raw.strip_prefix("URN:OID:"))
        .unwrap_or(raw);
    match normalized {
        "2.16.724.1.3.1.1.2.1.9" => tr(
            es,
            "Política de Firma AGE v1.9 (2.16.724.1.3.1.1.2.1.9)",
            "Spanish AGE Signature Policy v1.9 (2.16.724.1.3.1.1.2.1.9)",
        )
        .to_owned(),
        "2.16.724.1.3.1.1.2.1.8" => tr(
            es,
            "Política de Firma AGE v1.8 (2.16.724.1.3.1.1.2.1.8)",
            "Spanish AGE Signature Policy v1.8 (2.16.724.1.3.1.1.2.1.8)",
        )
        .to_owned(),
        "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf" => {
            tr(
                es,
                "Política de Firma FacturaE v3.1",
                "FacturaE v3.1 Signature Policy",
            )
            .to_owned()
        }
        _ => raw.to_owned(),
    }
}

fn status_label(signature: &DocumentSignature, es: bool) -> (&'static str, BadgeVariant) {
    match (signature.check.status, signature.later_pdf_revision) {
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
    }
}

#[component]
fn SignatureResult(es: bool, signature: DocumentSignature) -> Element {
    let (status, badge_variant) = status_label(&signature, es);
    let holder = signature
        .certificate
        .as_ref()
        .and_then(|c| c.holder_name.as_deref())
        .or(signature.check.subject.as_deref())
        .map(ToOwned::to_owned);
    let issuer = signature
        .certificate
        .as_ref()
        .and_then(|c| c.issuer_name.as_deref())
        .or(signature.check.issuer.as_deref())
        .map(ToOwned::to_owned);
    let policy = signature
        .check
        .policy
        .as_deref()
        .map(|raw| policy_display(raw, es));
    let roles = (!signature.check.claimed_roles.is_empty())
        .then(|| signature.check.claimed_roles.join(", "));
    let has_technical = signature.check.algorithm.is_some()
        || signature.check.subject.is_some()
        || signature.certificate.is_some();
    rsx! {
        Card { class: "verification-signature",
            div { class: "card-header-row",
                h2 { "{status}" }
                div { class: "chip-row",
                    Badge { variant: badge_variant, "{status}" }
                    Badge { variant: BadgeVariant::Outline, {signature.format.label()} }
                    if signature.check.is_countersignature {
                        Badge { variant: BadgeVariant::Secondary, {tr(es, "Contrafirma", "Countersignature")} }
                    }
                    if signature.check.is_document_timestamp {
                        Badge { variant: BadgeVariant::Secondary, {tr(es, "Sello de tiempo", "Document timestamp")} }
                    }
                }
            }
            dl { class: "details",
                if let Some(holder) = holder {
                    dt {
                        if signature.check.is_document_timestamp {
                            {tr(es, "Autoridad de sellado (TSA)", "Timestamp authority (TSA)")}
                        } else {
                            {tr(es, "Titular", "Holder")}
                        }
                    }
                    dd { class: "wrap-value", "{holder}" }
                }
                if let Some(issuer) = issuer {
                    dt { {tr(es, "Emisor", "Issuer")} }
                    dd { class: "wrap-value", "{issuer}" }
                }
                if let Some(ts) = &signature.check.timestamp {
                    dt { {tr(es, "Sello de tiempo (RFC 3161)", "Timestamp (RFC 3161)")} }
                    dd { class: "wrap-value",
                        match ts.status {
                            Integrity::Valid => {
                                let time = ts.gen_time.as_deref().unwrap_or("");
                                let tsa = ts.tsa_subject.as_deref().unwrap_or("");
                                if tsa.is_empty() {
                                    format!("{time} · {}", tr(es, "íntegro (cadena TSA no verificada)", "intact (TSA chain not verified)"))
                                } else {
                                    format!("{time} · {} ({tsa}; {})", tr(es, "íntegro", "intact"), tr(es, "cadena TSA no verificada", "TSA chain not verified"))
                                }
                            }
                            Integrity::Invalid => tr(es, "Sello de tiempo no válido", "Invalid timestamp").to_owned(),
                            Integrity::Unsupported => tr(es, "Presente (formato o algoritmo no compatible)", "Present (unsupported format or algorithm)").to_owned(),
                        }
                    }
                }
                if let Some(time) = &signature.check.claimed_signing_time {
                    dt { {tr(es, "Fecha declarada", "Claimed signing time")} }
                    dd { "{time} · " {tr(es, "sin sello de tiempo", "untrusted clock")} }
                }
                if let Some(policy) = policy {
                    dt { {tr(es, "Política de firma", "Signature policy")} }
                    dd { class: "wrap-value", "{policy}" }
                }
                if let Some(roles) = roles {
                    dt { {tr(es, "Rol declarado", "Claimed role")} }
                    dd { class: "wrap-value", "{roles}" }
                }
                if let Some(reason) = &signature.pdf_reason {
                    dt { {tr(es, "Motivo", "Reason")} }
                    dd { class: "wrap-value", "{reason}" }
                }
                if let Some(location) = &signature.pdf_location {
                    dt { {tr(es, "Ubicación", "Location")} }
                    dd { class: "wrap-value", "{location}" }
                }
                if let Some(contact) = &signature.pdf_contact_info {
                    dt { {tr(es, "Contacto", "Contact")} }
                    dd { class: "wrap-value", "{contact}" }
                }
                if let Some(later) = signature.later_pdf_revision {
                    dt { {tr(es, "Cobertura", "Coverage")} }
                    dd {
                        if later { {tr(es, "Hay contenido añadido tras esta firma.", "Content was added after this signature.")} }
                        else { {tr(es, "Cubre la versión actual del PDF.", "Covers the current PDF version.")} }
                    }
                }
                if let Some(cert) = &signature.certificate {
                    dt { {tr(es, "Validez del certificado", "Certificate validity")} }
                    dd {
                        "{cert.not_before} – {cert.not_after}"
                        if cert.expired_now {
                            " · "
                            {tr(es, "caducado actualmente", "currently expired")}
                        }
                    }
                    if cert.claims_qualified || cert.claims_qscd {
                        dt { {tr(es, "Declaraciones eIDAS", "eIDAS certificate claims")} }
                        dd {
                            if cert.claims_qualified && cert.claims_qscd {
                                {tr(es, "Declara certificado cualificado y dispositivo QSCD (sin validar frente a listas de confianza).", "Declares qualified certificate and QSCD (not verified against trusted lists).")}
                            } else if cert.claims_qualified {
                                {tr(es, "Declara certificado cualificado (sin validar frente a listas de confianza).", "Declares qualified certificate (not verified against trusted lists).")}
                            } else {
                                {tr(es, "Declara dispositivo QSCD (sin validar frente a listas de confianza).", "Declares QSCD (not verified against trusted lists).")}
                            }
                        }
                    }
                }
            }
            if has_technical {
                Collapsible { title: tr(es, "Detalles técnicos", "Technical details").to_owned(),
                    dl { class: "details",
                        if let Some(algorithm) = signature.check.algorithm {
                            dt { {tr(es, "Algoritmo", "Algorithm")} }
                            dd { {algorithm_name(algorithm)} }
                        }
                        if let Some(subject) = &signature.check.subject {
                            dt { {tr(es, "Titular (DN)", "Subject (DN)")} }
                            dd { class: "wrap-value", "{subject}" }
                        }
                        if let Some(issuer) = &signature.check.issuer {
                            dt { {tr(es, "Emisor (DN)", "Issuer (DN)")} }
                            dd { class: "wrap-value", "{issuer}" }
                        }
                        if let Some(cert) = &signature.certificate {
                            dt { {tr(es, "Número de serie", "Serial number")} }
                            dd { class: "technical-value", "{cert.serial_hex}" }
                            dt { {tr(es, "Huella SHA-256", "SHA-256 fingerprint")} }
                            dd { class: "technical-value", "{cert.fingerprint_hex}" }
                        }
                    }
                }
            }
        }
    }
}

fn format_verification_summary(filename: &str, checks: &[DocumentSignature], es: bool) -> String {
    let mut out = String::new();
    if !filename.is_empty() {
        let _ = writeln!(out, "{}: {filename}", tr(es, "Archivo", "File"));
    }
    for (idx, sig) in checks.iter().enumerate() {
        let (status, _) = status_label(sig, es);
        let role_tag = if sig.check.is_countersignature {
            tr(es, " [Contrafirma]", " [Countersignature]")
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{} #{}: {} ({}){}",
            tr(es, "Firma", "Signature"),
            idx + 1,
            status,
            sig.format.label(),
            role_tag
        );
        if let Some(holder) = sig
            .certificate
            .as_ref()
            .and_then(|c| c.holder_name.as_deref())
            .or(sig.check.subject.as_deref())
        {
            let _ = writeln!(out, "  {}: {holder}", tr(es, "Titular", "Holder"));
        }
        if let Some(issuer) = sig
            .certificate
            .as_ref()
            .and_then(|c| c.issuer_name.as_deref())
            .or(sig.check.issuer.as_deref())
        {
            let _ = writeln!(out, "  {}: {issuer}", tr(es, "Emisor", "Issuer"));
        }
        if let Some(ts) = &sig.check.timestamp {
            let ts_desc = match ts.status {
                Integrity::Valid => format!(
                    "{} ({})",
                    ts.gen_time.as_deref().unwrap_or(""),
                    tr(
                        es,
                        "íntegro, cadena TSA no verificada",
                        "intact, TSA chain not verified"
                    )
                ),
                Integrity::Invalid => tr(es, "no válido", "invalid").to_owned(),
                Integrity::Unsupported => tr(es, "no compatible", "unsupported").to_owned(),
            };
            let _ = writeln!(
                out,
                "  {}: {ts_desc}",
                tr(es, "Sello de tiempo (RFC 3161)", "Timestamp (RFC 3161)")
            );
        }
        if let Some(time) = &sig.check.claimed_signing_time {
            let _ = writeln!(
                out,
                "  {}: {time} ({})",
                tr(es, "Fecha declarada", "Claimed signing time"),
                tr(es, "sin sello de tiempo", "untrusted clock")
            );
        }
        if let Some(policy) = &sig.check.policy {
            let _ = writeln!(
                out,
                "  {}: {}",
                tr(es, "Política", "Policy"),
                policy_display(policy, es)
            );
        }
        if !sig.check.claimed_roles.is_empty() {
            let _ = writeln!(
                out,
                "  {}: {}",
                tr(es, "Rol declarado", "Claimed role"),
                sig.check.claimed_roles.join(", ")
            );
        }
        if let Some(algorithm) = sig.check.algorithm {
            let _ = writeln!(
                out,
                "  {}: {}",
                tr(es, "Algoritmo", "Algorithm"),
                algorithm_name(algorithm)
            );
        }
        if let Some(cert) = &sig.certificate {
            let _ = writeln!(out, "  SHA-256: {}", cert.fingerprint_hex);
        }
    }
    let _ = writeln!(
        out,
        "{}",
        tr(
            es,
            "Nota: comprobación local de integridad únicamente (sin cadena de confianza, revocación ni sello de tiempo).",
            "Note: local cryptographic integrity check only (no trust chain, revocation, or timestamp verification)."
        )
    );
    out
}

fn js_string_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_core::verification::SignatureFormat;
    use firmica_signing::{verification::SignatureCheck, SignatureAlgorithm};

    #[test]
    fn formats_bilingual_verification_summary_with_policy_roles_and_disclaimer() {
        let sig = DocumentSignature {
            format: SignatureFormat::Xades,
            check: SignatureCheck {
                subject: Some("CN=Ana Prueba".into()),
                issuer: Some("CN=AC Prueba".into()),
                status: Integrity::Valid,
                algorithm: Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
                claimed_signing_time: Some("2026-12-07T10:00:00Z".into()),
                policy: Some("urn:oid:2.16.724.1.3.1.1.2.1.9".into()),
                claimed_roles: vec!["emisor".into()],
                is_countersignature: false,
                is_document_timestamp: false,
                timestamp: None,
                certificate_der: None,
            },
            certificate: None,
            later_pdf_revision: None,
            pdf_reason: None,
            pdf_location: None,
            pdf_contact_info: None,
        };
        let summary = format_verification_summary("factura.xsig", &[sig], true);
        assert!(summary.contains("Archivo: factura.xsig"));
        assert!(summary.contains("Firma #1: Firma íntegra (XAdES)"));
        assert!(summary.contains("Política de Firma AGE v1.9"));
        assert!(summary.contains("Rol declarado: emisor"));
        assert!(summary.contains("sin sello de tiempo"));
        assert!(summary.contains("sin cadena de confianza"));
    }

    #[test]
    fn escapes_js_string_literals_safely() {
        assert_eq!(
            js_string_literal("a\"b\\c\nd\u{2028}"),
            "\"a\\\"b\\\\c\\nd\\u2028\""
        );
    }
}
