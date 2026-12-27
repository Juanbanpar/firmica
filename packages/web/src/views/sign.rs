//! Client-side document signing and smart-card authentication in the browser.
//!
//! Supports four complementary paths:
//! 1. Local `.p12` / `.pfx` certificate file unlocked strictly in WASM memory (zero uploads)
//!    with full PDF visual signature placement studio.
//! 2. Firmica / AutoFirma Local Bridge (`afirma://` + `wss://127.0.0.1`) for Spanish e-Gov
//!    PKCS#11 smart cards, direct PC/SC DNIe, Firefox NSS, Windows CNG, and macOS Keychain.
//! 3. European `Web eID` browser extension bridge (`window.postMessage`) for EU national
//!    PKCS#11 eIDs and DNIe: both authentication and full consent-bound document signing
//!    (`web-eid:get-signing-certificate` + `web-eid:sign`).
//! 4. Experimental Chromium `WebUSB CCID` probe (with honest reporting when stock Chromium
//!    blocks standard USB Smart Card class `0x0B` under `kProtectedClasses`).

use crate::bridges::{afirma, web_eid, webusb_ccid};
use crate::browser_io::{download_bytes, load_preferences, pick_single_file};
use crate::Route;
use dioxus::prelude::*;
use firmica_core::{preferences::AppPreferences, signing::SigningReview};
use firmica_signing::{
    format::{ContentMode, Format, TemplateFields},
    limits::MAX_CONTENT_BYTES,
    pkcs12::{parse_pkcs12, Pkcs12Entry, Pkcs12Error, MAX_PKCS12_BYTES},
    SigningKey,
};
use firmica_validation::{assess_document_signing, Restriction};
use std::{
    cell::RefCell,
    rc::Rc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use ui::{
    appearance_summary, format_bytes, hex_upper, tr, use_spanish, use_verification_input, Alert,
    AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant, Card,
    CheckField, Collapsible, ContinueSigning, Icon, Input, PdfDocumentViewer, ReviewAppearance,
    SelectedDocument, SignatureStep, SigningLayout, SigningResult, SigningStep,
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
enum CertificateSource {
    Pkcs12(usize),
    WebEid,
}

#[derive(Clone, Debug)]
struct UnlockedCertSummary {
    source: CertificateSource,
    label: String,
    issuer: String,
    valid_range: String,
    expired: bool,
    qualified: bool,
    template_fields: TemplateFields,
}

#[derive(Clone, Debug)]
struct AuthenticatedCardInfo {
    source: &'static str,
    subject: String,
    issuer: String,
    valid_range: String,
    qualified: bool,
    fingerprint_short: String,
}

fn format_for_afirma_name(format: &Format) -> &'static str {
    match format {
        Format::Pades(_) => "PAdES",
        Format::Xades(opts) if opts.facturae => "FacturaE",
        Format::Xades(_) => "XAdES",
        _ => "CAdES",
    }
}

fn now_system_time() -> SystemTime {
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::now().max(0.0) as u64;
        UNIX_EPOCH + Duration::from_millis(ms)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = Duration::ZERO;
        let _ = UNIX_EPOCH;
        SystemTime::now()
    }
}

fn format_ymd(ts: SystemTime) -> String {
    let secs = ts
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

fn build_cert_summary(
    der: &[u8],
    source: CertificateSource,
    fallback_label: String,
) -> UnlockedCertSummary {
    let assessment = assess_document_signing(der, now_system_time()).ok();
    let cn = assessment
        .as_ref()
        .and_then(|a| a.subject_name().map(str::to_owned))
        .unwrap_or(fallback_label);
    let issuer = assessment
        .as_ref()
        .and_then(|a| a.issuer_name().map(str::to_owned))
        .unwrap_or_default();
    let valid_range = assessment
        .as_ref()
        .map(|a| {
            format!(
                "{} – {}",
                format_ymd(a.not_before()),
                format_ymd(a.not_after())
            )
        })
        .unwrap_or_default();
    let expired = assessment
        .as_ref()
        .is_some_and(|a| a.restrictions().contains(&Restriction::Expired));
    let qualified = assessment.as_ref().is_some_and(|a| a.is_qualified());
    let template_fields = TemplateFields {
        subject_cn: Some(cn.clone()),
        issuer_cn: (!issuer.is_empty()).then_some(issuer.clone()),
        subject_o: assessment
            .as_ref()
            .and_then(|a| a.subject_organization().map(str::to_owned)),
        given_name: assessment
            .as_ref()
            .and_then(|a| a.subject_given_name().map(str::to_owned)),
        surname: assessment
            .as_ref()
            .and_then(|a| a.subject_surname().map(str::to_owned)),
        subject_serial: assessment
            .as_ref()
            .and_then(|a| a.subject_serial_number().map(str::to_owned)),
        cert_serial: assessment.as_ref().map(|a| hex_upper(a.serial())),
        reason: None,
        location: None,
        contact_info: None,
    };
    UnlockedCertSummary {
        source,
        label: cn,
        issuer,
        valid_range,
        expired,
        qualified,
        template_fields,
    }
}

fn summarize_cert_der(der: &[u8], source: &'static str) -> AuthenticatedCardInfo {
    let assessment = assess_document_signing(der, now_system_time());
    let subject = assessment
        .as_ref()
        .ok()
        .and_then(|a| {
            a.subject_name()
                .map(str::to_owned)
                .or_else(|| Some(a.subject().to_owned()))
        })
        .unwrap_or_else(|| "Certificate".to_owned());
    let issuer = assessment
        .as_ref()
        .ok()
        .and_then(|a| a.issuer_name().map(str::to_owned))
        .unwrap_or_default();
    let valid_range = assessment
        .as_ref()
        .ok()
        .map(|a| {
            format!(
                "{} – {}",
                format_ymd(a.not_before()),
                format_ymd(a.not_after())
            )
        })
        .unwrap_or_default();
    let qualified = assessment.as_ref().is_ok_and(|a| a.is_qualified());
    let fp = firmica_signing::certificate_fingerprint(der);
    let hex = hex_upper(&fp);
    AuthenticatedCardInfo {
        source,
        subject,
        issuer,
        valid_range,
        qualified,
        fingerprint_short: hex.chars().take(16).collect(),
    }
}

/// 4-step browser document signing + European/Spanish PKCS#11 smart card workflows.
#[component]
pub fn Sign() -> Element {
    let es = use_spanish();
    let navigator = use_navigator();
    let mut verify_input = use_verification_input();

    let mut prefs = use_signal(AppPreferences::default);
    use_future(move || async move {
        prefs.set(load_preferences().await);
    });

    let mut step = use_signal(|| SigningStep::Document);
    let mut document = use_signal(|| None::<SelectedDocument>);
    let mut format = use_signal(|| Format::cades(ContentMode::Attached));
    let mut busy = use_signal(|| false);
    let mut status_msg = use_signal(|| None::<(AlertVariant, String)>);

    // Local .p12 / .pfx state (private keys stay strictly in browser WASM memory, zeroized on clear).
    let mut p12_file = use_signal(|| None::<SelectedDocument>);
    let mut p12_password = use_signal(|| Zeroizing::new(String::new()));
    let unlocked_entries = use_hook(|| Rc::new(RefCell::new(Vec::<Pkcs12Entry>::new())));
    let mut p12_summaries = use_signal(Vec::<UnlockedCertSummary>::new);

    // Web eID signing certificate state (private key stays strictly on the PKCS#11 / DNIe smart card).
    let mut web_eid_cert = use_signal(|| None::<web_eid::WebEidSigningCertificate>);
    let mut web_eid_summary = use_signal(|| None::<UnlockedCertSummary>);

    // Active signing certificate selection (either local .p12 index or Web eID smart card).
    let mut selected_source = use_signal(|| None::<CertificateSource>);

    // Bridge authentication / smart-card inspection feedback.
    let mut bridge_auth = use_signal(|| None::<AuthenticatedCardInfo>);
    let mut webusb_feedback = use_signal(|| None::<(AlertVariant, String)>);

    // Step 4 review consent + signed output.
    let mut acknowledged = use_signal(|| false);
    let mut preview_ready = use_signal(|| true);
    let mut signed_output = use_signal(|| None::<SelectedDocument>);

    let entries_for_unlock = unlocked_entries.clone();
    let entries_for_sign = unlocked_entries.clone();
    let entries_for_clear = unlocked_entries.clone();

    let choose_document = move |_| {
        if busy() {
            return;
        }
        busy.set(true);
        status_msg.set(None);
        spawn(async move {
            match pick_single_file(MAX_CONTENT_BYTES, "").await {
                Ok(Some(doc)) => {
                    format.set(doc.default_format());
                    document.set(Some(doc));
                    signed_output.set(None);
                    acknowledged.set(false);
                    step.set(SigningStep::Certificate);
                }
                Ok(None) => {}
                Err(()) => status_msg.set(Some((
                    AlertVariant::Destructive,
                    tr(
                        es,
                        "No se pudo leer el archivo o supera el límite de 16 MiB.",
                        "Could not read the file or it exceeds the 16 MiB limit.",
                    )
                    .to_owned(),
                ))),
            }
            busy.set(false);
        });
    };

    let choose_p12 = move |_| {
        if busy() {
            return;
        }
        busy.set(true);
        status_msg.set(None);
        spawn(async move {
            match pick_single_file(MAX_PKCS12_BYTES, ".p12,.pfx").await {
                Ok(Some(file)) => {
                    p12_file.set(Some(file));
                    p12_password.set(Zeroizing::new(String::new()));
                }
                Ok(None) => {}
                Err(()) => status_msg.set(Some((
                    AlertVariant::Destructive,
                    tr(
                        es,
                        "No se pudo abrir el archivo .p12/.pfx (máximo 8 MiB).",
                        "Could not open the .p12/.pfx file (maximum 8 MiB).",
                    )
                    .to_owned(),
                ))),
            }
            busy.set(false);
        });
    };

    let unlock_p12 = move |_| {
        let Some(file) = p12_file.peek().clone() else {
            return;
        };
        let pass = std::mem::take(&mut *p12_password.write());
        match parse_pkcs12(file.bytes(), pass.as_str()) {
            Ok(entries) => {
                let mut summaries = Vec::with_capacity(entries.len());
                for (index, entry) in entries.iter().enumerate() {
                    let der = &entry.key.identity().certificate_der;
                    let fallback = entry
                        .alias
                        .clone()
                        .unwrap_or_else(|| format!("Certificate #{}", index + 1));
                    summaries.push(build_cert_summary(
                        der,
                        CertificateSource::Pkcs12(index),
                        fallback,
                    ));
                }
                *entries_for_unlock.borrow_mut() = entries;
                selected_source.set(Some(CertificateSource::Pkcs12(0)));
                acknowledged.set(false);
                p12_summaries.set(summaries);
                status_msg.set(Some((
                    AlertVariant::Success,
                    tr(
                        es,
                        "Certificado desbloqueado solo en memoria del navegador.",
                        "Certificate unlocked strictly in browser memory.",
                    )
                    .to_owned(),
                )));
            }
            Err(Pkcs12Error::IncorrectPassword) => status_msg.set(Some((
                AlertVariant::Destructive,
                tr(
                    es,
                    "Contraseña incorrecta para el archivo .p12/.pfx.",
                    "Incorrect password for the .p12/.pfx file.",
                )
                .to_owned(),
            ))),
            Err(Pkcs12Error::UnsupportedAlgorithm) => status_msg.set(Some((
                AlertVariant::Warning,
                tr(
                    es,
                    "Este archivo usa un cifrado no compatible en el navegador. Usa Firmica Escritorio para abrirlo.",
                    "This file uses an encryption algorithm unsupported in the browser. Use Firmica Desktop to open it.",
                )
                .to_owned(),
            ))),
            Err(_) => status_msg.set(Some((
                AlertVariant::Destructive,
                tr(
                    es,
                    "El archivo no es un certificado .p12/.pfx válido o no contiene una clave de firma.",
                    "The file is not a valid .p12/.pfx or does not contain a usable signing key.",
                )
                .to_owned(),
            ))),
        }
    };

    let select_web_eid_cert = move |_| {
        if busy() {
            return;
        }
        busy.set(true);
        status_msg.set(None);
        let lang = if es { "es" } else { "en" };
        spawn(async move {
            match web_eid::get_signing_certificate(lang).await {
                Ok(cert) => {
                    let summary = build_cert_summary(
                        &cert.certificate_der,
                        CertificateSource::WebEid,
                        "Web eID".to_owned(),
                    );
                    web_eid_summary.set(Some(summary));
                    web_eid_cert.set(Some(cert));
                    selected_source.set(Some(CertificateSource::WebEid));
                    acknowledged.set(false);
                    status_msg.set(Some((
                        AlertVariant::Success,
                        tr(
                            es,
                            "Certificado de firma Web eID seleccionado. Configura el formato y revisa antes de firmar con tu PIN.",
                            "Web eID signing certificate selected. Configure the format and review before signing with your PIN.",
                        )
                        .to_owned(),
                    )));
                }
                Err(err) => status_msg.set(Some((AlertVariant::Warning, err))),
            }
            busy.set(false);
        });
    };

    let sign_reviewed_document = move |_| {
        if busy() || !acknowledged() {
            return;
        }
        let Some(doc) = document.peek().clone() else {
            return;
        };
        let Some(source) = selected_source() else {
            return;
        };
        let fmt = format();
        let current_prefs = prefs.peek().clone();

        match source {
            CertificateSource::Pkcs12(idx) => {
                let mut entries_ref = entries_for_sign.borrow_mut();
                let Some(entry) = entries_ref.get_mut(idx) else {
                    return;
                };
                let Some(alg) = entry.key.capabilities().first().map(|c| c.algorithm) else {
                    status_msg.set(Some((
                        AlertVariant::Destructive,
                        tr(
                            es,
                            "El certificado no admite algoritmos de firma.",
                            "Certificate has no supported signing algorithm.",
                        )
                        .to_owned(),
                    )));
                    return;
                };
                let (doc_name, doc_bytes) = doc.into_signing_input();
                let out_name = current_prefs.format_output_filename(
                    &doc_name,
                    fmt.extension(),
                    fmt.label(),
                    "",
                );
                let prepared = SigningReview::prepare(
                    doc_name,
                    doc_bytes,
                    entry.key.identity(),
                    entry.key.capabilities(),
                    alg,
                    fmt,
                );
                match prepared {
                    Ok(review) => match review.approve().sign(&mut entry.key) {
                        Ok(signed_bytes) => {
                            let result_doc =
                                SelectedDocument::new(out_name.clone(), signed_bytes.clone());
                            signed_output.set(Some(result_doc));
                            acknowledged.set(false);
                            status_msg.set(None);
                            let mime = if out_name.ends_with(".pdf") {
                                "application/pdf"
                            } else {
                                "application/octet-stream"
                            };
                            spawn(async move {
                                let _ = download_bytes(&out_name, mime, &signed_bytes).await;
                            });
                        }
                        Err(_) => status_msg.set(Some((
                            AlertVariant::Destructive,
                            tr(
                                es,
                                "No se pudo completar la firma en el navegador.",
                                "Could not complete signing in the browser.",
                            )
                            .to_owned(),
                        ))),
                    },
                    Err(_) => status_msg.set(Some((
                        AlertVariant::Destructive,
                        tr(
                            es,
                            "El certificado o el archivo no cumplen los requisitos para firmar (por ejemplo, certificado caducado o PDF cifrado).",
                            "The certificate or file does not meet signing requirements (for example, expired certificate or encrypted PDF).",
                        )
                        .to_owned(),
                    ))),
                }
            }
            CertificateSource::WebEid => {
                let Some(cert) = web_eid_cert.peek().clone() else {
                    return;
                };
                let (doc_name, doc_bytes) = doc.into_signing_input();
                let out_name = current_prefs.format_output_filename(
                    &doc_name,
                    fmt.extension(),
                    fmt.label(),
                    "",
                );
                let alg = cert.preferred_algorithm;
                let prepared =
                    match web_eid::prepare_web_eid_document(doc_name, doc_bytes, &cert, alg, fmt) {
                        Ok(p) => p,
                        Err(err) => {
                            status_msg.set(Some((AlertVariant::Destructive, err)));
                            return;
                        }
                    };
                busy.set(true);
                status_msg.set(Some((
                    AlertVariant::Info,
                    tr(
                        es,
                        "Introduce el PIN de firma en la ventana de Web eID para completar la operación…",
                        "Enter your signing PIN in the Web eID dialog to complete signing…",
                    )
                    .to_owned(),
                )));
                let lang = if es { "es" } else { "en" };
                spawn(async move {
                    match web_eid::sign_hash(&cert, prepared.algorithm, &prepared.digest, lang)
                        .await
                    {
                        Ok(sig_res) => {
                            match web_eid::finalize_web_eid_document(prepared, &sig_res) {
                                Ok(signed_bytes) => {
                                    let mime = if out_name.ends_with(".pdf") {
                                        "application/pdf"
                                    } else {
                                        "application/octet-stream"
                                    };
                                    let _ = download_bytes(&out_name, mime, &signed_bytes).await;
                                    signed_output
                                        .set(Some(SelectedDocument::new(out_name, signed_bytes)));
                                    acknowledged.set(false);
                                    status_msg.set(None);
                                }
                                Err(err) => status_msg.set(Some((AlertVariant::Destructive, err))),
                            }
                        }
                        Err(err) => status_msg.set(Some((AlertVariant::Warning, err))),
                    }
                    busy.set(false);
                });
            }
        }
    };

    let sign_via_afirma_desktop = move |_| {
        if busy() {
            return;
        }
        let Some(doc) = document.peek().clone() else {
            return;
        };
        let fmt = format();
        let current_prefs = prefs.peek().clone();
        busy.set(true);
        status_msg.set(Some((
            AlertVariant::Info,
            tr(
                es,
                "Conectando con Firmica Escritorio / AutoFirma en tu ordenador… Revisa la ventana de confirmación.",
                "Connecting to Firmica Desktop / AutoFirma on your computer… Check the confirmation window.",
            )
            .to_owned(),
        )));
        spawn(async move {
            let fmt_name = format_for_afirma_name(&fmt);
            match afirma::sign_document(doc.bytes(), fmt_name, "SHA256withRSA").await {
                Ok(res) => {
                    if let Some(cert_der) = &res.certificate_der {
                        bridge_auth.set(Some(summarize_cert_der(cert_der, "Firmica / AutoFirma")));
                    }
                    let out_name = current_prefs.format_output_filename(
                        doc.name(),
                        fmt.extension(),
                        fmt.label(),
                        "",
                    );
                    let mime = if out_name.ends_with(".pdf") {
                        "application/pdf"
                    } else {
                        "application/octet-stream"
                    };
                    let _ = download_bytes(&out_name, mime, &res.signature_bytes).await;
                    signed_output.set(Some(SelectedDocument::new(out_name, res.signature_bytes)));
                    status_msg.set(None);
                }
                Err(err) => status_msg.set(Some((AlertVariant::Warning, err))),
            }
            busy.set(false);
        });
    };

    let auth_via_afirma_desktop = move |_| {
        if busy() {
            return;
        }
        busy.set(true);
        status_msg.set(None);
        spawn(async move {
            match afirma::select_certificate().await {
                Ok(cert_der) => {
                    bridge_auth.set(Some(summarize_cert_der(&cert_der, "Firmica / AutoFirma")));
                    status_msg.set(Some((
                        AlertVariant::Success,
                        tr(
                            es,
                            "Certificado leído desde tu ordenador / DNIe / tarjeta PKCS#11.",
                            "Certificate read from your computer / DNIe / PKCS#11 smart card.",
                        )
                        .to_owned(),
                    )));
                }
                Err(err) => status_msg.set(Some((AlertVariant::Warning, err))),
            }
            busy.set(false);
        });
    };

    let auth_via_web_eid = move |_| {
        if busy() {
            return;
        }
        busy.set(true);
        status_msg.set(None);
        let lang = if es { "es" } else { "en" };
        spawn(async move {
            match web_eid::authenticate(lang).await {
                Ok(res) => {
                    bridge_auth.set(Some(summarize_cert_der(
                        &res.certificate_der,
                        "Web eID (PKCS#11)",
                    )));
                    status_msg.set(Some((
                        AlertVariant::Success,
                        if es {
                            format!(
                                "Autenticación Web eID completada ({} · {} bytes firmados).",
                                res.algorithm_label,
                                res.signature_bytes.len()
                            )
                        } else {
                            format!(
                                "Web eID authentication succeeded ({} · {} signature bytes).",
                                res.algorithm_label,
                                res.signature_bytes.len()
                            )
                        },
                    )));
                }
                Err(err) => status_msg.set(Some((AlertVariant::Warning, err))),
            }
            busy.set(false);
        });
    };

    let probe_webusb = move |_| {
        if busy() {
            return;
        }
        busy.set(true);
        webusb_feedback.set(None);
        spawn(async move {
            match webusb_ccid::probe_usb_ccid_reader().await {
                Ok(reader) => {
                    let atr_hex = hex_upper(&reader.atr_bytes);
                    let dnie_tag = if reader.is_dnie {
                        tr(es, " · DNIe español detectado", " · Spanish DNIe detected")
                    } else {
                        ""
                    };
                    webusb_feedback.set(Some((
                        AlertVariant::Info,
                        format!("{} · ATR: {}{}", reader.reader_name, atr_hex, dnie_tag),
                    )));
                }
                Err(err) => {
                    let variant = match err {
                        webusb_ccid::WebUsbError::Cancelled => AlertVariant::Info,
                        _ => AlertVariant::Warning,
                    };
                    webusb_feedback.set(Some((variant, err.user_message(es))));
                }
            }
            busy.set(false);
        });
    };

    if let Some(done_doc) = signed_output() {
        let dl_doc = done_doc.clone();
        let verify_doc = done_doc.clone();
        return rsx! {
            main { class: "page",
                SigningResult {
                    es,
                    output: Some(done_doc.name().to_owned()),
                    on_open: move |_| {
                        let d = dl_doc.clone();
                        spawn(async move {
                            let mime = if d.name().ends_with(".pdf") { "application/pdf" } else { "application/octet-stream" };
                            let _ = download_bytes(d.name(), mime, d.bytes()).await;
                        });
                    },
                    on_verify: move |_| {
                        verify_input.set(Some(verify_doc.clone()));
                        navigator.push(Route::Home {});
                    },
                    on_reset: move |_| {
                        signed_output.set(None);
                        document.set(None);
                        acknowledged.set(false);
                        step.set(SigningStep::Document);
                    },
                }
            }
        };
    }

    let current_doc = document();
    let local_summaries = p12_summaries();
    let eid_summary = web_eid_summary();
    let active_source = selected_source();
    let selected_summary = match &active_source {
        Some(CertificateSource::Pkcs12(idx)) => local_summaries.get(*idx).cloned(),
        Some(CertificateSource::WebEid) => eid_summary.clone(),
        None => None,
    };
    let doc_meta = current_doc
        .as_ref()
        .map(|d| (d.name().to_owned(), d.bytes().len()));
    let cert_label = selected_summary.as_ref().map(|c| c.label.clone());
    let current_step = step();

    rsx! {
        SigningLayout {
            step: current_step,
            es,
            document: doc_meta,
            certificate_label: cert_label,
            busy: busy(),
            on_back: move |_| {
                acknowledged.set(false);
                if let Some(prev) = current_step.previous() {
                    step.set(prev);
                }
            },
            match current_step {
                SigningStep::Document => rsx! {
                    Card {
                        h2 { {tr(es, "Elige el archivo que quieres firmar", "Choose the file you want to sign")} }
                        p { class: "supporting-text",
                            {tr(
                                es,
                                "El documento se procesa únicamente en tu navegador. Puedes firmar con un archivo .p12/.pfx local, con Web eID (DNIe / tarjeta PKCS#11) o con Firmica Escritorio.",
                                "Your file is processed strictly inside your browser. Sign with a local .p12/.pfx file, with Web eID (DNIe / PKCS#11 smart card), or with Firmica Desktop.",
                            )}
                        }
                        div { class: "actions",
                            Button { variant: ButtonVariant::Primary, disabled: busy(), onclick: choose_document,
                                AppIcon { icon: Icon::Document }
                                {tr(es, "Elegir archivo…", "Choose file…")}
                            }
                        }
                        if let Some(doc) = &current_doc {
                            p { class: "supporting-text",
                                strong { "{doc.name()}" } " · {format_bytes(doc.bytes().len())}"
                            }
                            ContinueSigning { es, disabled: busy(), onclick: move |_| step.set(SigningStep::Certificate) }
                        }
                    }
                    Card {
                        h3 { {tr(es, "¿Solo quieres comprobar tu DNIe o tarjeta PKCS#11?", "Just testing your DNIe or PKCS#11 smart card?")} }
                        p { class: "supporting-text",
                            {tr(
                                es,
                                "Puedes autenticarte y leer tu certificado usando el puente local Firmica/AutoFirma (Administración española) o la extensión europea Web eID.",
                                "You can authenticate and read your certificate using the Firmica/AutoFirma local bridge (Spanish e-Gov) or the European Web eID extension.",
                            )}
                        }
                        div { class: "actions",
                            Button { variant: ButtonVariant::Outline, size: ButtonSize::Small, disabled: busy(), onclick: auth_via_afirma_desktop,
                                {tr(es, "Leer certificado (Firmica / AutoFirma)", "Read certificate (Firmica / AutoFirma)")}
                            }
                            Button { variant: ButtonVariant::Outline, size: ButtonSize::Small, disabled: busy(), onclick: auth_via_web_eid,
                                {tr(es, "Autenticar con Web eID (UE)", "Authenticate with Web eID (EU)")}
                            }
                        }
                        if let Some(info) = bridge_auth() {
                            Alert { variant: AlertVariant::Success,
                                strong { "{info.subject}" }
                                " ({info.source})"
                                if !info.issuer.is_empty() { " · {info.issuer}" }
                                if !info.valid_range.is_empty() { " · {info.valid_range}" }
                                if info.qualified { " · eIDAS QC" }
                                " · SHA-256: {info.fingerprint_short}…"
                            }
                        }
                    }
                },
                SigningStep::Certificate => rsx! {
                    div { class: "task-grid",
                        div { class: "task-card",
                            h3 { {tr(es, "1. Archivo de certificado (.p12 / .pfx)", "1. Certificate file (.p12 / .pfx)")} }
                            p {
                                {tr(
                                    es,
                                    "Funciona en cualquier navegador sin instalar nada (compatible con certificados FNMT-RCM). La clave nunca sale de la memoria de esta pestaña.",
                                    "Works in any browser with zero install (supports FNMT-RCM exports). Your private key never leaves this tab's memory.",
                                )}
                            }
                            div { class: "actions",
                                Button { variant: ButtonVariant::Primary, size: ButtonSize::Small, disabled: busy(), onclick: choose_p12,
                                    {tr(es, "Elegir archivo .p12 / .pfx…", "Choose .p12 / .pfx file…")}
                                }
                                if !local_summaries.is_empty() {
                                    Button {
                                        variant: ButtonVariant::Ghost,
                                        size: ButtonSize::Small,
                                        onclick: move |_| {
                                            entries_for_clear.borrow_mut().clear();
                                            p12_summaries.set(Vec::new());
                                            if matches!(selected_source(), Some(CertificateSource::Pkcs12(_))) {
                                                selected_source.set(if web_eid_cert().is_some() {
                                                    Some(CertificateSource::WebEid)
                                                } else {
                                                    None
                                                });
                                            }
                                            p12_file.set(None);
                                            p12_password.set(Zeroizing::new(String::new()));
                                        },
                                        {tr(es, "Borrar de memoria", "Clear from memory")}
                                    }
                                }
                            }
                            if let Some(p12) = p12_file() {
                                p { class: "supporting-text", strong { "{p12.name()}" } }
                                label { class: "field-label", {tr(es, "Contraseña del certificado", "Certificate password")}
                                    Input {
                                        r#type: "password",
                                        autocomplete: "off",
                                        value: "{p12_password.read().as_str()}",
                                        oninput: move |ev: FormEvent| p12_password.set(Zeroizing::new(ev.value())),
                                    }
                                }
                                Button { variant: ButtonVariant::Secondary, size: ButtonSize::Small, onclick: unlock_p12,
                                    {tr(es, "Desbloquear certificado", "Unlock certificate")}
                                }
                            }
                            if !local_summaries.is_empty() {
                                for item in &local_summaries {
                                    {
                                        let src = item.source.clone();
                                        let idx = match src {
                                            CertificateSource::Pkcs12(i) => i,
                                            CertificateSource::WebEid => 0,
                                        };
                                        let active = active_source == Some(src.clone());
                                        rsx! {
                                            div { key: "cert-{idx}", class: "diag-row",
                                                div { class: "diag-row-main",
                                                    span { class: "diag-row-label", "{item.label}" }
                                                    span { class: "diag-row-detail",
                                                        "{item.issuer}"
                                                        if !item.valid_range.is_empty() { " · {item.valid_range}" }
                                                    }
                                                }
                                                if item.expired {
                                                    Badge { variant: BadgeVariant::Destructive, {tr(es, "Caducado", "Expired")} }
                                                } else if item.qualified {
                                                    Badge { variant: BadgeVariant::Success, "eIDAS QC" }
                                                }
                                                Button {
                                                    variant: if active { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                    size: ButtonSize::Small,
                                                    onclick: move |_| {
                                                        selected_source.set(Some(src.clone()));
                                                        acknowledged.set(false);
                                                    },
                                                    if active { {tr(es, "Seleccionado", "Selected")} } else { {tr(es, "Usar", "Use")} }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        div { class: "task-card",
                            h3 { {tr(es, "2. DNIe y tarjetas PKCS#11 (Web eID)", "2. DNIe & PKCS#11 smart cards (Web eID)")} }
                            p {
                                {tr(
                                    es,
                                    "Firma documentos (PAdES con posición visual, CAdES, XAdES, FacturaE, JAdES) directamente en Chrome, Firefox, Edge o Safari usando la extensión abierta Web eID. El PIN solo se introduce en el diálogo nativo de Web eID tras tu revisión.",
                                    "Sign documents (PAdES with visual placement, CAdES, XAdES, FacturaE, JAdES) directly in Chrome, Firefox, Edge, or Safari using the open-source Web eID extension. Your PIN is requested in the native Web eID dialog only after review.",
                                )}
                            }
                            div { class: "actions",
                                Button { variant: ButtonVariant::Primary, size: ButtonSize::Small, disabled: busy(), onclick: select_web_eid_cert,
                                    {tr(es, "Seleccionar certificado Web eID…", "Select Web eID certificate…")}
                                }
                                Button { variant: ButtonVariant::Outline, size: ButtonSize::Small, disabled: busy(), onclick: auth_via_web_eid,
                                    {tr(es, "Autenticar", "Authenticate")}
                                }
                            }
                            if let Some(item) = &eid_summary {
                                {
                                    let active = active_source == Some(CertificateSource::WebEid);
                                    rsx! {
                                        div { class: "diag-row",
                                            div { class: "diag-row-main",
                                                span { class: "diag-row-label", "{item.label}" }
                                                span { class: "diag-row-detail",
                                                    "Web eID (PKCS#11)"
                                                    if !item.issuer.is_empty() { " · {item.issuer}" }
                                                    if !item.valid_range.is_empty() { " · {item.valid_range}" }
                                                }
                                            }
                                            if item.expired {
                                                Badge { variant: BadgeVariant::Destructive, {tr(es, "Caducado", "Expired")} }
                                            } else if item.qualified {
                                                Badge { variant: BadgeVariant::Success, "eIDAS QC" }
                                            }
                                            Button {
                                                variant: if active { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                size: ButtonSize::Small,
                                                onclick: move |_| {
                                                    selected_source.set(Some(CertificateSource::WebEid));
                                                    acknowledged.set(false);
                                                },
                                                if active { {tr(es, "Seleccionado", "Selected")} } else { {tr(es, "Usar", "Use")} }
                                            }
                                        }
                                    }
                                }
                            }

                            hr {}
                            h3 { {tr(es, "3. Firmica Escritorio / AutoFirma (puente local)", "3. Firmica Desktop / AutoFirma (local bridge)")} }
                            p {
                                {tr(
                                    es,
                                    "Conecta directamente con Firmica Escritorio o AutoFirma (el mismo puente local de AEAT, Sede Electrónica y Cl@ve) para firmar con tu DNIe (PC/SC), Firefox NSS o almacén del sistema.",
                                    "Connects directly to Firmica Desktop or AutoFirma (the same local bridge used by AEAT and Cl@ve) to sign with your DNIe (PC/SC), Firefox NSS, or OS certificate store.",
                                )}
                            }
                            div { class: "actions",
                                Button { variant: ButtonVariant::Secondary, size: ButtonSize::Small, disabled: busy() || current_doc.is_none(), onclick: sign_via_afirma_desktop,
                                    {tr(es, "Firmar con Firmica Escritorio / AutoFirma", "Sign with Firmica Desktop / AutoFirma")}
                                }
                                Button { variant: ButtonVariant::Outline, size: ButtonSize::Small, disabled: busy(), onclick: auth_via_afirma_desktop,
                                    {tr(es, "Solo leer certificado", "Read certificate only")}
                                }
                            }
                        }
                    }

                    if selected_summary.is_some() {
                        ContinueSigning {
                            es,
                            disabled: busy(),
                            onclick: move |_| step.set(SigningStep::Signature),
                        }
                    }

                    Collapsible { title: tr(es, "Diagnóstico experimental WebUSB CCID (bloqueado en clase 0x0B por Chromium)", "Experimental WebUSB CCID probe (class 0x0B blocked by stock Chromium)").to_owned(),
                        p { class: "supporting-text",
                            {tr(
                                es,
                                "Los navegadores Chromium estándar bloquean el acceso WebUSB a lectores de tarjeta inteligente de clase USB 0x0B (política de seguridad kProtectedClasses). Esta sonda solo funciona con interfaces vendor-class (0xFF) o entornos sin bloqueo; para firmar con DNIe o tarjeta PKCS#11, usa Web eID o Firmica Escritorio arriba.",
                                "Stock Chromium browsers block WebUSB claimInterface() on standard USB Smart Card class 0x0B interfaces (kProtectedClasses security policy). This probe only succeeds on vendor-class (0xFF) interfaces or unlocked environments; to sign with DNIe or PKCS#11 smart cards, use Web eID or Firmica Desktop above.",
                            )}
                        }
                        div { class: "actions",
                            Button { variant: ButtonVariant::Outline, size: ButtonSize::Small, disabled: busy(), onclick: probe_webusb,
                                {tr(es, "Probar lector USB CCID…", "Probe USB CCID reader…")}
                            }
                        }
                        if let Some((variant, info)) = webusb_feedback() {
                            Alert { variant, "{info}" }
                        }
                    }

                    if let Some(info) = bridge_auth() {
                        Alert { variant: AlertVariant::Success,
                            strong { "{info.subject}" } " ({info.source})"
                            if !info.issuer.is_empty() { " · {info.issuer}" }
                        }
                    }
                },
                SigningStep::Signature => {
                    if let Some(doc) = current_doc.clone() {
                        let fields = selected_summary.as_ref().map(|s| s.template_fields.clone());
                        rsx! {
                            SignatureStep {
                                document: doc,
                                format,
                                certificate: fields,
                                es,
                                desktop: true,
                                busy: busy(),
                                on_next: move |_| {
                                    acknowledged.set(false);
                                    step.set(SigningStep::Review);
                                },
                            }
                        }
                    } else {
                        rsx! {}
                    }
                }
                SigningStep::Review => {
                    let fmt = format();
                    let appearance_text = appearance_summary(&fmt, es);
                    let is_web_eid = active_source == Some(CertificateSource::WebEid);
                    rsx! {
                        Card {
                            h2 { {tr(es, "Revisa antes de firmar", "Review before signing")} }
                            dl { class: "details",
                                if let Some(doc) = &current_doc {
                                    dt { {tr(es, "Documento", "Document")} }
                                    dd { "{doc.name()} ({format_bytes(doc.bytes().len())})" }
                                }
                                if let Some(cert) = &selected_summary {
                                    dt { {tr(es, "Certificado", "Certificate")} }
                                    dd {
                                        "{cert.label}"
                                        if is_web_eid { " · Web eID (PKCS#11)" }
                                    }
                                }
                                dt { {tr(es, "Formato", "Format")} }
                                dd { "{fmt.label()}" }
                                if let Some(app_desc) = appearance_text {
                                    dt { {tr(es, "Firma visible", "Visible signature")} }
                                    dd { "{app_desc}" }
                                }
                            }
                            if let (Some(doc), Format::Pades(opts)) = (&current_doc, &fmt) {
                                {
                                    let preview_bytes: std::sync::Arc<[u8]> =
                                        std::sync::Arc::from(doc.bytes());
                                    if let Some(app) = &opts.appearance {
                                        let preview_pages: Vec<u32> = app
                                            .placements
                                            .iter()
                                            .map(|p| p.page)
                                            .collect();
                                        rsx! {
                                            ReviewAppearance {
                                                bytes: preview_bytes,
                                                pages: preview_pages,
                                                es,
                                                document_name: Some(doc.name().to_owned()),
                                                on_ready: move |ready| preview_ready.set(ready),
                                            }
                                        }
                                    } else {
                                        rsx! {
                                            Collapsible {
                                                title: tr(es, "Vista previa del documento PDF", "Preview PDF document").to_owned(),
                                                PdfDocumentViewer {
                                                    bytes: preview_bytes,
                                                    document_name: doc.name().to_owned(),
                                                    es,
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            CheckField {
                                checked: acknowledged(),
                                disabled: busy(),
                                on_change: move |v| acknowledged.set(v),
                                {tr(
                                    es,
                                    "He revisado el documento y autorizo firmarlo con el certificado seleccionado.",
                                    "I have reviewed the document and authorize signing it with the selected certificate.",
                                )}
                            }
                            div { class: "actions",
                                Button { variant: ButtonVariant::Ghost, disabled: busy(), onclick: move |_| { acknowledged.set(false); step.set(SigningStep::Signature); },
                                    {tr(es, "Volver", "Back")}
                                }
                                Button {
                                    variant: ButtonVariant::Primary,
                                    disabled: busy() || !acknowledged() || !preview_ready(),
                                    onclick: sign_reviewed_document,
                                    AppIcon { icon: Icon::Sign }
                                    if is_web_eid {
                                        {tr(es, "Firmar con Web eID y descargar", "Sign with Web eID and download")}
                                    } else {
                                        {tr(es, "Firmar y descargar", "Sign and download")}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some((variant, msg)) = status_msg() {
                Alert { variant, "{msg}" }
            }
        }
    }
}
