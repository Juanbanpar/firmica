//! Standalone X.509, RFC 3161, eIDAS 2.0 (EAA/PID, LoTE/LoLoTE, 1-QWAC/2-QWAC),
//! and ISO 19005 PDF/A-1..4 conformance inspection panel for [`super::VerificationPage`].

use super::page::{DocumentPicker, ReportSaveOutcome, ReportSaveResult, VerificationReportFile};
use crate::{
    t, tr, try_use_locale, Alert, AlertVariant, Badge, BadgeVariant, Button, ButtonSize,
    ButtonVariant, Card, CheckField, Collapsible, Input, Locale, SelectedDocument, TabContent,
    TabList, TabTrigger, Tabs, TextKey,
};
use dioxus::prelude::*;
use firmica_core::verification::{
    audit_pdfa, audit_pdfa_against, eaa, export_dss_eaa_report_json, export_dss_eaa_report_xml,
    export_dss_lote_analysis_json, export_dss_lote_analysis_xml, export_dss_qwac_report_json,
    export_dss_qwac_report_xml, export_dss_simple_certificate_report_json,
    export_dss_simple_certificate_report_xml, format_iso8601_time, parse_lote, parse_trusted_list,
    parse_verified_lote, validate_certificate, validate_eaa_qualification, validate_qwac,
    validate_timestamp_token, AttestationStatus, CertificateValidationReport, EaaFormat,
    EaaQualificationInput, EaaValidationReport, EtsiValidationPolicy, LoTEAnalysisRecord,
    LoTESummary, PdfAAuditReport, PdfAFlavor, PdfASeverity, QwacValidationInput,
    QwacValidationReport, ReportExportOptions, StandaloneTimestampValidationReport, TrustAnchor,
    TrustedListSummary, ValidationIndication,
};
use std::time::SystemTime;

const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;

/// Parameters passed to the host's opt-in SSRF-hardened HTTPS 1-QWAC / 2-QWAC website probe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QwacProbeRequest {
    /// Public `https://` website URL to probe.
    pub website_url: String,
    /// Optional local trust anchor / EU Member State TSL bytes (PEM/DER/XML) for qualification.
    pub trust_material: Option<Vec<u8>>,
}

/// Outcome of an opt-in HTTPS 1-QWAC / 2-QWAC website probe.
#[derive(Clone, Debug)]
pub enum QwacProbeOutcome {
    /// Peer TLS chain (and optional RFC 8288 2-QWAC binding JWS) retrieved and validated.
    Probed {
        /// Validated QWAC report.
        report: Box<QwacValidationReport>,
        /// Discovered 2-QWAC `Link: rel="tls-certificate-binding"` URL, if advertised.
        binding_url: Option<String>,
    },
    /// Supplied URL was not a valid public `https://` endpoint.
    InvalidUrl,
    /// Target resolved to a non-public / loopback / private IP address (SSRF guard).
    NonPublicAddress,
    /// TLS handshake, HTTP request, or binding download failed.
    Failed,
}

/// Async result returned by the host's opt-in QWAC HTTPS probe callback.
pub type QwacProbeResult = std::pin::Pin<Box<dyn std::future::Future<Output = QwacProbeOutcome>>>;

#[component]
pub(super) fn StandaloneEidas2Panel(
    es: bool,
    mut busy: Signal<bool>,
    on_pick: Callback<usize, DocumentPicker>,
    on_save_report: Option<Callback<VerificationReportFile, ReportSaveResult>>,
    on_probe_qwac: Option<Callback<QwacProbeRequest, QwacProbeResult>>,
    mut save_notice: Signal<Option<ReportSaveOutcome>>,
    active_pdf: Option<SelectedDocument>,
) -> Element {
    let locale = try_use_locale().unwrap_or(if es { Locale::Es } else { Locale::En });
    let mut panel_error = use_signal(|| None::<String>);

    // 1. Standalone X.509 & RFC 3161
    let mut standalone_cert = use_signal(|| None::<(String, CertificateValidationReport)>);
    let mut standalone_ts = use_signal(|| None::<(String, StandaloneTimestampValidationReport)>);

    // 2. EAA / PID (SD-JWT VC & mdoc) + optional companion Status List, LoTE, TSL
    let mut eaa_status_list = use_signal(|| None::<(String, Vec<u8>)>);
    let mut eaa_trust_file = use_signal(|| None::<(String, Vec<u8>)>);
    let mut eaa_kb_aud = use_signal(String::new);
    let mut eaa_kb_nonce = use_signal(String::new);
    let mut standalone_eaa = use_signal(|| {
        None::<(
            String,
            EaaValidationReport,
            Vec<(String, String)>,
            Option<bool>,
        )>
    });

    // 3. 1-QWAC / 2-QWAC (offline or opt-in live HTTPS probe)
    let mut qwac_url = use_signal(String::new);
    let mut qwac_binding_file = use_signal(|| None::<(String, String)>);
    let mut qwac_trust_file = use_signal(|| None::<(String, Vec<u8>)>);
    let mut qwac_probe_ack = use_signal(|| false);
    let mut standalone_qwac = use_signal(|| None::<(String, QwacValidationReport, Option<String>)>);

    // 4. LoTE / LoLoTE (JSON & XML) + optional scheme-operator signer certificate
    let mut lote_signer_file = use_signal(|| None::<(String, Vec<u8>)>);
    let mut standalone_lote = use_signal(|| None::<(String, LoTESummary, SystemTime)>);

    // 5. PDF/A-1/2/3/4 conformance auditor (ISO 19005)
    let mut pdfa_target = use_signal(|| "auto".to_owned());
    let mut standalone_pdfa = use_signal(|| None::<(String, PdfAAuditReport)>);

    let trigger_save = move |filename: String, extension: &str, bytes: Vec<u8>| {
        let mut busy = busy;
        let mut save_notice = save_notice;
        let Some(save_cb) = on_save_report else {
            return;
        };
        if *busy.peek() {
            return;
        }
        let rf = VerificationReportFile {
            filename,
            extension: extension.to_owned(),
            bytes,
        };
        busy.set(true);
        spawn(async move {
            save_notice.set(Some(save_cb.call(rf).await));
            busy.set(false);
        });
    };

    let mut inspect_x509_or_ts = move |is_timestamp: bool| {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        panel_error.set(None);
        let fut = on_pick.call(4 * 1024 * 1024);
        spawn(async move {
            match fut.await {
                Ok(Some(doc)) => {
                    let pol = EtsiValidationPolicy {
                        require_revocation_check: false,
                        ..EtsiValidationPolicy::default()
                    };
                    if is_timestamp {
                        let rep = validate_timestamp_token(doc.bytes(), None, &pol);
                        standalone_ts.set(Some((doc.name().to_owned(), rep)));
                    } else {
                        let certs = decode_certs_pem_or_der(doc.bytes());
                        let leaf = certs.first().map(Vec::as_slice).unwrap_or(doc.bytes());
                        let chain = certs.get(1..).unwrap_or(&[]);
                        let rep = validate_certificate(leaf, chain, &[], &[], &pol);
                        standalone_cert.set(Some((doc.name().to_owned(), rep)));
                    }
                }
                Ok(None) => {}
                Err(()) => panel_error.set(Some(
                    tr(
                        es,
                        "No se pudo leer el certificado o sello de tiempo.",
                        "Could not read certificate or timestamp file.",
                    )
                    .to_owned(),
                )),
            }
            busy.set(false);
        });
    };

    let mut inspect_eaa = move || {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        panel_error.set(None);
        let status_list_raw = eaa_status_list.peek().as_ref().map(|(_, b)| b.clone());
        let trust_raw = eaa_trust_file.peek().as_ref().map(|(_, b)| b.clone());
        let kb_aud = {
            let v = eaa_kb_aud.peek().trim().to_owned();
            (!v.is_empty()).then_some(v)
        };
        let kb_nonce = {
            let v = eaa_kb_nonce.peek().trim().to_owned();
            (!v.is_empty()).then_some(v)
        };
        let fut = on_pick.call(MAX_ARTIFACT_BYTES);
        spawn(async move {
            match fut.await {
                Ok(Some(doc)) => {
                    let now = crate::platform::now_system_time();
                    let (policy, tsls, lotes) = load_optional_trust_lists(trust_raw.as_deref());
                    let parsed_sl = status_list_raw
                        .as_deref()
                        .and_then(|raw| eaa::verify_status_list(raw, None).ok());

                    let bytes = doc.bytes();
                    let parsed = if let Ok(text) = std::str::from_utf8(bytes) {
                        if text.trim().contains('~') {
                            eaa::verify_sd_jwt(
                                text.trim(),
                                kb_aud.as_deref(),
                                kb_nonce.as_deref(),
                                None,
                            )
                            .ok()
                            .map(|sd| {
                                let claims = sd
                                    .disclosed_claims
                                    .iter()
                                    .map(|(k, v)| (k.clone(), v.to_string()))
                                    .collect::<Vec<_>>();
                                let att_status = resolve_status_list(
                                    parsed_sl.as_ref(),
                                    sd.status_reference.as_ref(),
                                    now,
                                );
                                let holder_ok = sd.key_binding.map(|k| k.sd_hash_matched);
                                let rep = validate_eaa_qualification(
                                    &EaaQualificationInput {
                                        format: EaaFormat::SdJwtVc,
                                        credential_type: sd.vct.unwrap_or_else(|| "SD-JWT".into()),
                                        signature_valid: true,
                                        holder_binding_valid: holder_ok,
                                        issuer_cert_der: sd.issuer_cert_der,
                                        issuer_chain_der: sd.issuer_chain_der,
                                        issued_at: sd.issued_at,
                                        not_before: sd.not_before,
                                        expires_at: sd.expires_at,
                                        attestation_status: att_status,
                                        crls_der: Vec::new(),
                                        ocsps_der: Vec::new(),
                                        trusted_lists: &tsls,
                                        lotes: &lotes,
                                    },
                                    &policy,
                                    now,
                                );
                                (rep, claims, holder_ok)
                            })
                        } else {
                            None
                        }
                    } else {
                        eaa::verify_mdoc(bytes, None, None)
                            .ok()
                            .and_then(|mut docs| docs.drain(..).next())
                            .map(|md| {
                                let claims = md
                                    .attributes
                                    .iter()
                                    .map(|a| {
                                        (
                                            format!("{} / {}", a.namespace, a.element_identifier),
                                            format!("{:?}", a.element_value),
                                        )
                                    })
                                    .collect::<Vec<_>>();
                                let att_status = resolve_status_list(
                                    parsed_sl.as_ref(),
                                    md.status_reference.as_ref(),
                                    now,
                                );
                                let holder_ok = md.device_signed_verified;
                                let rep = validate_eaa_qualification(
                                    &EaaQualificationInput {
                                        format: EaaFormat::Mdoc,
                                        credential_type: md.doc_type,
                                        signature_valid: true,
                                        holder_binding_valid: holder_ok,
                                        issuer_cert_der: md.issuer_cert_der,
                                        issuer_chain_der: md.issuer_chain_der,
                                        issued_at: None,
                                        not_before: None,
                                        expires_at: None,
                                        attestation_status: att_status,
                                        crls_der: Vec::new(),
                                        ocsps_der: Vec::new(),
                                        trusted_lists: &tsls,
                                        lotes: &lotes,
                                    },
                                    &policy,
                                    now,
                                );
                                (rep, claims, holder_ok)
                            })
                    };
                    if let Some((rep, claims, holder_ok)) = parsed {
                        standalone_eaa.set(Some((doc.name().to_owned(), rep, claims, holder_ok)));
                    } else {
                        panel_error.set(Some(
                            tr(
                                es,
                                "No se pudo verificar el archivo como SD-JWT VC ni como ISO 18013-5 mdoc.",
                                "Could not verify the file as an SD-JWT VC or ISO 18013-5 mdoc attestation.",
                            )
                            .to_owned(),
                        ));
                    }
                }
                Ok(None) => {}
                Err(()) => panel_error.set(Some(
                    tr(
                        es,
                        "No se pudo leer el archivo de atestación EAA / PID.",
                        "Could not read the EAA / PID attestation file.",
                    )
                    .to_owned(),
                )),
            }
            busy.set(false);
        });
    };

    let mut inspect_qwac_offline = move || {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        panel_error.set(None);
        let url_opt = {
            let v = qwac_url.peek().trim().to_owned();
            (!v.is_empty()).then_some(v)
        };
        let binding_jws = qwac_binding_file.peek().as_ref().map(|(_, s)| s.clone());
        let trust_raw = qwac_trust_file.peek().as_ref().map(|(_, b)| b.clone());
        let fut = on_pick.call(4 * 1024 * 1024);
        spawn(async move {
            match fut.await {
                Ok(Some(doc)) => {
                    let certs = decode_certs_pem_or_der(doc.bytes());
                    if certs.is_empty() {
                        panel_error.set(Some(
                            tr(
                                es,
                                "El archivo seleccionado no contiene un certificado X.509 válido (DER o PEM).",
                                "The selected file does not contain a valid X.509 certificate (DER or PEM).",
                            )
                            .to_owned(),
                        ));
                    } else {
                        let (policy, _, _) = load_optional_trust_lists(trust_raw.as_deref());
                        let input = QwacValidationInput {
                            website_url: url_opt,
                            tls_cert_chain_der: certs,
                            tls_binding_jws: binding_jws,
                            ..QwacValidationInput::default()
                        };
                        let rep = validate_qwac(&input, &policy);
                        standalone_qwac.set(Some((doc.name().to_owned(), rep, None)));
                    }
                }
                Ok(None) => {}
                Err(()) => panel_error.set(Some(
                    tr(
                        es,
                        "No se pudo leer el certificado TLS / QWAC.",
                        "Could not read the TLS / QWAC certificate file.",
                    )
                    .to_owned(),
                )),
            }
            busy.set(false);
        });
    };

    let mut inspect_lote = move || {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        panel_error.set(None);
        let signer_raw = lote_signer_file.peek().as_ref().map(|(_, b)| b.clone());
        let fut = on_pick.call(MAX_ARTIFACT_BYTES);
        spawn(async move {
            match fut.await {
                Ok(Some(doc)) => {
                    let now = crate::platform::now_system_time();
                    let result = if let Some(ref raw_signer) = signer_raw {
                        let anchors: Vec<TrustAnchor> = decode_certs_pem_or_der(raw_signer)
                            .into_iter()
                            .filter_map(TrustAnchor::from_der)
                            .collect();
                        if anchors.is_empty() {
                            Err(())
                        } else {
                            parse_verified_lote(doc.bytes(), &anchors, now).map_err(|_| ())
                        }
                    } else {
                        parse_lote(doc.bytes()).map_err(|_| ())
                    };
                    match result {
                        Ok(summary) => {
                            standalone_lote.set(Some((doc.name().to_owned(), summary, now)));
                        }
                        Err(()) => panel_error.set(Some(
                            tr(
                                es,
                                "No se pudo analizar o verificar la firma de la lista LoTE / LoLoTE.",
                                "Could not parse or verify the signature of the LoTE / LoLoTE list.",
                            )
                            .to_owned(),
                        )),
                    }
                }
                Ok(None) => {}
                Err(()) => panel_error.set(Some(
                    tr(
                        es,
                        "No se pudo leer el archivo LoTE / LoLoTE.",
                        "Could not read the LoTE / LoLoTE file.",
                    )
                    .to_owned(),
                )),
            }
            busy.set(false);
        });
    };

    let mut run_pdfa_audit = move |name: String, bytes: &[u8]| {
        panel_error.set(None);
        let target = pdfa_target.peek().clone();
        let res = if target == "auto" {
            audit_pdfa(bytes)
        } else if let Some(flavor) = PdfAFlavor::parse_label(&target) {
            audit_pdfa_against(bytes, flavor)
        } else {
            audit_pdfa(bytes)
        };
        match res {
            Ok(rep) => standalone_pdfa.set(Some((name, rep))),
            Err(_) => panel_error.set(Some(
                tr(
                    es,
                    "No se pudo auditar el archivo PDF (puede estar cifrado o dañado).",
                    "Could not audit the PDF file (it may be encrypted or malformed).",
                )
                .to_owned(),
            )),
        }
    };

    let mut pick_and_audit_pdfa = move || {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        panel_error.set(None);
        let fut = on_pick.call(MAX_ARTIFACT_BYTES);
        spawn(async move {
            match fut.await {
                Ok(Some(doc)) => run_pdfa_audit(doc.name().to_owned(), doc.bytes()),
                Ok(None) => {}
                Err(()) => panel_error.set(Some(
                    tr(
                        es,
                        "No se pudo leer el archivo PDF.",
                        "Could not read the PDF file.",
                    )
                    .to_owned(),
                )),
            }
            busy.set(false);
        });
    };

    rsx! {
        Collapsible {
            title: t(locale, TextKey::VerifyEidas2Section).to_owned(),
            if let Some(err) = panel_error() {
                Alert { variant: AlertVariant::Destructive, "{err}" }
            }
            Tabs {
                default_value: "eaa".to_owned(),
                TabList {
                    TabTrigger { value: "eaa".to_owned(), {t(locale, TextKey::VerifyTabEaa)} }
                    TabTrigger { value: "oid4vc".to_owned(), "OID4VC" }
                    TabTrigger { value: "qwac".to_owned(), {t(locale, TextKey::VerifyTabQwac)} }
                    TabTrigger { value: "lote".to_owned(), {t(locale, TextKey::VerifyTabLote)} }
                    TabTrigger { value: "pdfa".to_owned(), {t(locale, TextKey::VerifyTabPdfa)} }
                    TabTrigger { value: "x509".to_owned(), {t(locale, TextKey::VerifyTabX509)} }
                }

                TabContent { value: "eaa".to_owned(),
                    Card {
                        p { class: "supporting-text",
                            {tr(
                                es,
                                "Verifica atestaciones electrónicas de atributos (SD-JWT VC RFC 9901 e ISO/IEC 18013-5 mdoc), revocación mediante Token Status List (JWT/CWT) y cualificación frente a listas LoTE / TSL.",
                                "Verify Electronic Attestations of Attributes (RFC 9901 SD-JWT VC and ISO/IEC 18013-5 mdoc), Token Status List (JWT/CWT) revocation, and qualification against LoTE / TSL lists.",
                            )}
                        }
                        div { class: "actions",
                            Button {
                                variant: ButtonVariant::Primary,
                                size: ButtonSize::Small,
                                id: "verify-inspect-eaa",
                                disabled: busy(),
                                onclick: move |_| inspect_eaa(),
                                {tr(es, "Verificar EAA / PID (SD-JWT / mdoc)…", "Verify EAA / PID (SD-JWT / mdoc)…")}
                            }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                disabled: busy(),
                                onclick: move |_| {
                                    if *busy.peek() { return; }
                                    busy.set(true);
                                    let fut = on_pick.call(4 * 1024 * 1024);
                                    spawn(async move {
                                        if let Ok(Some(doc)) = fut.await {
                                            eaa_status_list.set(Some((doc.name().to_owned(), doc.bytes().to_vec())));
                                        }
                                        busy.set(false);
                                    });
                                },
                                {tr(es, "Cargar Token Status List…", "Attach Token Status List…")}
                            }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                disabled: busy(),
                                onclick: move |_| {
                                    if *busy.peek() { return; }
                                    busy.set(true);
                                    let fut = on_pick.call(MAX_ARTIFACT_BYTES);
                                    spawn(async move {
                                        if let Ok(Some(doc)) = fut.await {
                                            eaa_trust_file.set(Some((doc.name().to_owned(), doc.bytes().to_vec())));
                                        }
                                        busy.set(false);
                                    });
                                },
                                {tr(es, "Cargar LoTE / TSL / CA…", "Attach LoTE / TSL / CA…")}
                            }
                        }
                        div { class: "actions",
                            if let Some((ref sl_name, _)) = *eaa_status_list.read() {
                                {
                                    let sl_prefix = tr(es, "Lista de estado: ", "Status List: ");
                                    rsx! {
                                        Badge { variant: BadgeVariant::Secondary, "{sl_prefix}{sl_name}" }
                                    }
                                }
                                Button {
                                    variant: ButtonVariant::Ghost,
                                    size: ButtonSize::Small,
                                    onclick: move |_| eaa_status_list.set(None),
                                    {tr(es, "Quitar", "Clear")}
                                }
                            }
                            if let Some((ref tr_name, _)) = *eaa_trust_file.read() {
                                Badge { variant: BadgeVariant::Secondary, "LoTE/TSL: {tr_name}" }
                                Button {
                                    variant: ButtonVariant::Ghost,
                                    size: ButtonSize::Small,
                                    onclick: move |_| eaa_trust_file.set(None),
                                    {tr(es, "Quitar", "Clear")}
                                }
                            }
                        }
                        Collapsible {
                            title: tr(es, "Vinculación de titular SD-JWT (kb+jwt aud / nonce opcional)", "Optional SD-JWT holder key-binding (kb+jwt aud / nonce)").to_owned(),
                            div { class: "field-grid",
                                label { class: "field-label",
                                    {tr(es, "Audiencia esperada (aud)", "Expected audience (aud)")}
                                    Input {
                                        id: "verify-eaa-aud".to_owned(),
                                        value: eaa_kb_aud(),
                                        placeholder: "https://verifier.example.eu".to_owned(),
                                        disabled: busy(),
                                        oninput: move |e: FormEvent| eaa_kb_aud.set(e.value()),
                                    }
                                }
                                label { class: "field-label",
                                    {tr(es, "Nonce esperado", "Expected nonce")}
                                    Input {
                                        id: "verify-eaa-nonce".to_owned(),
                                        value: eaa_kb_nonce(),
                                        disabled: busy(),
                                        oninput: move |e: FormEvent| eaa_kb_nonce.set(e.value()),
                                    }
                                }
                            }
                        }
                    }
                    if let Some((ref eaa_name, ref eaa_rep, ref claims, holder_ok)) = *standalone_eaa.read() {
                        Card {
                            h3 { "{eaa_name}" }
                            div { class: "actions",
                                Badge { variant: BadgeVariant::Secondary, "{eaa_rep.format.as_dss_label()}" }
                                Badge { variant: BadgeVariant::Primary, "{eaa_rep.qualification.as_dss_code()}" }
                                Badge {
                                    variant: indication_variant(eaa_rep.indication),
                                    "{eaa_rep.indication.dss_code()}"
                                }
                                if let Some(ok) = holder_ok {
                                    Badge {
                                        variant: if ok { BadgeVariant::Success } else { BadgeVariant::Destructive },
                                        if ok {
                                            {tr(es, "Titular verificado", "Holder binding verified")}
                                        } else {
                                            {tr(es, "Vinculación no válida", "Holder binding failed")}
                                        }
                                    }
                                }
                            }
                            dl { class: "details",
                                dt { {tr(es, "Tipo de credencial", "Credential type")} }
                                dd { class: "wrap-value", "{eaa_rep.credential_type}" }
                                dt { {tr(es, "Estado (Token Status List)", "Status (Token Status List)")} }
                                dd { "{eaa_rep.attestation_status.as_dss_str()}" }
                                if let Some(ref provider) = eaa_rep.matched_provider_name {
                                    dt { {tr(es, "Proveedor de confianza", "Trusted provider")} }
                                    dd { class: "wrap-value",
                                        "{provider}"
                                        if let Some(ref terr) = eaa_rep.matched_territory {
                                            " ({terr})"
                                        }
                                    }
                                }
                            }
                            if !claims.is_empty() {
                                h4 { {tr(es, "Atributos divulgados", "Disclosed attributes")} }
                                dl { class: "details",
                                    for (k, v) in claims.iter() {
                                        dt { "{k}" }
                                        dd { class: "wrap-value", "{v}" }
                                    }
                                }
                            }
                            for err in eaa_rep.errors.iter() {
                                p { class: "supporting-text", "{err}" }
                            }
                            if on_save_report.is_some() {
                                {
                                    let rep_xml = eaa_rep.clone();
                                    let name_xml = eaa_name.clone();
                                    let rep_json = eaa_rep.clone();
                                    let name_json = eaa_name.clone();
                                    rsx! {
                                        div { class: "actions",
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let xml = export_dss_eaa_report_xml(&rep_xml);
                                                    trigger_save(format!("{name_xml}-eaa-report.xml"), "xml", xml.into_bytes());
                                                },
                                                {tr(es, "Exportar DSS EAA XML…", "Export DSS EAA XML…")}
                                            }
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let json = export_dss_eaa_report_json(&rep_json).to_string();
                                                    trigger_save(format!("{name_json}-eaa-report.json"), "json", json.into_bytes());
                                                },
                                                {tr(es, "Exportar DSS EAA JSON…", "Export DSS EAA JSON…")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                TabContent { value: "oid4vc".to_owned(),
                    super::oid4vc::Oid4vcPanel { es, busy, on_pick }
                }

                TabContent { value: "qwac".to_owned(),
                    Card {
                        p { class: "supporting-text",
                            {tr(
                                es,
                                "Evalúa certificados web 1-QWAC y 2-QWAC (ETSI TS 119 411-5 V2.1.1) sin conexión o mediante una sonda HTTPS explícita que captura la cadena TLS y el enlace RFC 8288 rel=\"tls-certificate-binding\".",
                                "Validate 1-QWAC and 2-QWAC website certificates (ETSI TS 119 411-5 V2.1.1) offline or via an explicit opt-in HTTPS probe capturing the TLS chain and RFC 8288 rel=\"tls-certificate-binding\" JWS.",
                            )}
                        }
                        label { class: "field-label",
                            {tr(es, "URL o dominio del sitio web", "Website URL or hostname")}
                            Input {
                                id: "verify-qwac-url".to_owned(),
                                r#type: "url".to_owned(),
                                value: qwac_url(),
                                placeholder: "https://example.eu".to_owned(),
                                disabled: busy(),
                                oninput: move |e: FormEvent| {
                                    qwac_probe_ack.set(false);
                                    qwac_url.set(e.value());
                                },
                            }
                        }
                        div { class: "actions",
                            Button {
                                variant: ButtonVariant::Primary,
                                size: ButtonSize::Small,
                                id: "verify-inspect-qwac",
                                disabled: busy(),
                                onclick: move |_| inspect_qwac_offline(),
                                {tr(es, "Verificar certificado QWAC (.cer/.pem)…", "Verify QWAC certificate (.cer/.pem)…")}
                            }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                disabled: busy(),
                                onclick: move |_| {
                                    if *busy.peek() { return; }
                                    busy.set(true);
                                    let fut = on_pick.call(512 * 1024);
                                    spawn(async move {
                                        if let Ok(Some(doc)) = fut.await {
                                            if let Ok(text) = std::str::from_utf8(doc.bytes()) {
                                                qwac_binding_file.set(Some((doc.name().to_owned(), text.trim().to_owned())));
                                            }
                                        }
                                        busy.set(false);
                                    });
                                },
                                {tr(es, "Cargar enlace 2-QWAC (JWS)…", "Attach 2-QWAC binding (JWS)…")}
                            }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                disabled: busy(),
                                onclick: move |_| {
                                    if *busy.peek() { return; }
                                    busy.set(true);
                                    let fut = on_pick.call(MAX_ARTIFACT_BYTES);
                                    spawn(async move {
                                        if let Ok(Some(doc)) = fut.await {
                                            qwac_trust_file.set(Some((doc.name().to_owned(), doc.bytes().to_vec())));
                                        }
                                        busy.set(false);
                                    });
                                },
                                {tr(es, "Cargar TSL / CA de confianza…", "Attach TSL / Trust Anchor…")}
                            }
                        }
                        div { class: "actions",
                            if let Some((ref b_name, _)) = *qwac_binding_file.read() {
                                Badge { variant: BadgeVariant::Secondary, "2-QWAC JWS: {b_name}" }
                                Button {
                                    variant: ButtonVariant::Ghost,
                                    size: ButtonSize::Small,
                                    onclick: move |_| qwac_binding_file.set(None),
                                    {tr(es, "Quitar", "Clear")}
                                }
                            }
                            if let Some((ref t_name, _)) = *qwac_trust_file.read() {
                                Badge { variant: BadgeVariant::Secondary, "TSL/CA: {t_name}" }
                                Button {
                                    variant: ButtonVariant::Ghost,
                                    size: ButtonSize::Small,
                                    onclick: move |_| qwac_trust_file.set(None),
                                    {tr(es, "Quitar", "Clear")}
                                }
                            }
                        }
                        if let Some(probe_cb) = on_probe_qwac {
                            CheckField {
                                id: "verify-qwac-probe-ack".to_owned(),
                                checked: qwac_probe_ack(),
                                disabled: busy() || qwac_url.read().trim().is_empty(),
                                on_change: move |checked: bool| qwac_probe_ack.set(checked),
                                {tr(
                                    es,
                                    "Autorizo conectar por HTTPS público al sitio indicado para inspeccionar su certificado TLS y enlace 2-QWAC.",
                                    "I authorize connecting via public HTTPS to the URL above to inspect its TLS certificate and 2-QWAC binding.",
                                )}
                            }
                            div { class: "actions",
                                Button {
                                    variant: ButtonVariant::Secondary,
                                    size: ButtonSize::Small,
                                    id: "verify-qwac-live-probe",
                                    disabled: busy() || !qwac_probe_ack() || qwac_url.read().trim().is_empty(),
                                    onclick: move |_| {
                                        if *busy.peek() { return; }
                                        let url = qwac_url.peek().trim().to_owned();
                                        let trust_material = qwac_trust_file.peek().as_ref().map(|(_, b)| b.clone());
                                        busy.set(true);
                                        panel_error.set(None);
                                        let fut = probe_cb.call(QwacProbeRequest {
                                            website_url: url.clone(),
                                            trust_material,
                                        });
                                        spawn(async move {
                                            match fut.await {
                                                QwacProbeOutcome::Probed { report, binding_url } => {
                                                    standalone_qwac.set(Some((url, *report, binding_url)));
                                                }
                                                QwacProbeOutcome::InvalidUrl => panel_error.set(Some(
                                                    tr(
                                                        es,
                                                        "Introduce una URL pública https:// válida para la sonda QWAC.",
                                                        "Enter a valid public https:// URL for live QWAC probing.",
                                                    ).to_owned(),
                                                )),
                                                QwacProbeOutcome::NonPublicAddress => panel_error.set(Some(
                                                    tr(
                                                        es,
                                                        "Sonda bloqueada: el dominio resolvió a una dirección no pública.",
                                                        "Probe blocked: hostname resolved to a non-public IP address.",
                                                    ).to_owned(),
                                                )),
                                                QwacProbeOutcome::Failed => panel_error.set(Some(
                                                    tr(
                                                        es,
                                                        "No se pudo completar la conexión HTTPS o descargar el enlace 2-QWAC.",
                                                        "Could not complete the HTTPS handshake or fetch the 2-QWAC binding.",
                                                    ).to_owned(),
                                                )),
                                            }
                                            busy.set(false);
                                        });
                                    },
                                    {tr(es, "Sondear sitio HTTPS en vivo…", "Probe live HTTPS website…")}
                                }
                            }
                        }
                    }
                    if let Some((ref qwac_name, ref qwac_rep, ref binding_url)) = *standalone_qwac.read() {
                        Card {
                            h3 { "{qwac_name}" }
                            div { class: "actions",
                                Badge { variant: BadgeVariant::Primary, "{qwac_rep.profile.as_dss_id()}" }
                                Badge {
                                    variant: indication_variant(qwac_rep.indication),
                                    "{qwac_rep.indication.dss_code()}"
                                }
                                if qwac_rep.hostname.is_some() {
                                    Badge {
                                        variant: if qwac_rep.domain_matched { BadgeVariant::Success } else { BadgeVariant::Destructive },
                                        if qwac_rep.domain_matched {
                                            {tr(es, "SAN coincidente", "SAN matched")}
                                        } else {
                                            {tr(es, "SAN no coincide", "SAN mismatch")}
                                        }
                                    }
                                }
                            }
                            dl { class: "details",
                                if let Some(ref host) = qwac_rep.hostname {
                                    dt { {tr(es, "Dominio", "Hostname")} }
                                    dd { class: "wrap-value", "{host}" }
                                }
                                if let Some(ref subj) = qwac_rep.certificate_subject {
                                    dt { {tr(es, "Titular", "Subject")} }
                                    dd { class: "wrap-value", "{subj}" }
                                }
                                if let Some(ref burl) = binding_url {
                                    dt { {tr(es, "Enlace 2-QWAC (RFC 8288)", "2-QWAC Binding URL (RFC 8288)")} }
                                    dd { class: "technical-value wrap-value", "{burl}" }
                                }
                            }
                            for warn in qwac_rep.warnings.iter() {
                                p { class: "supporting-text", "{warn}" }
                            }
                            for err in qwac_rep.errors.iter() {
                                p { class: "supporting-text", "{err}" }
                            }
                            if on_save_report.is_some() {
                                {
                                    let rep_xml = qwac_rep.clone();
                                    let name_xml = sanitize_stem(qwac_name);
                                    let rep_json = qwac_rep.clone();
                                    let name_json = sanitize_stem(qwac_name);
                                    rsx! {
                                        div { class: "actions",
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let xml = export_dss_qwac_report_xml(&rep_xml);
                                                    trigger_save(format!("{name_xml}-qwac-report.xml"), "xml", xml.into_bytes());
                                                },
                                                {tr(es, "Exportar DSS QWAC XML…", "Export DSS QWAC XML…")}
                                            }
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let json = export_dss_qwac_report_json(&rep_json);
                                                    trigger_save(format!("{name_json}-qwac-report.json"), "json", json.into_bytes());
                                                },
                                                {tr(es, "Exportar DSS QWAC JSON…", "Export DSS QWAC JSON…")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                TabContent { value: "lote".to_owned(),
                    Card {
                        p { class: "supporting-text",
                            {tr(
                                es,
                                "Inspecciona listas ETSI TS 119 602 de entidades de confianza (LoTE / LoLoTE) en JSON (JAdES) o XML (XAdES). Adjunta el certificado del operador del esquema para verificar criptográficamente la firma.",
                                "Inspect ETSI TS 119 602 Lists of Trusted Entities (LoTE / LoLoTE) in JSON (JAdES) or XML (XAdES). Attach a scheme-operator certificate to cryptographically verify its signature.",
                            )}
                        }
                        div { class: "actions",
                            Button {
                                variant: ButtonVariant::Primary,
                                size: ButtonSize::Small,
                                id: "verify-inspect-lote",
                                disabled: busy(),
                                onclick: move |_| inspect_lote(),
                                {tr(es, "Inspeccionar LoTE / LoLoTE…", "Inspect LoTE / LoLoTE…")}
                            }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                disabled: busy(),
                                onclick: move |_| {
                                    if *busy.peek() { return; }
                                    busy.set(true);
                                    let fut = on_pick.call(4 * 1024 * 1024);
                                    spawn(async move {
                                        if let Ok(Some(doc)) = fut.await {
                                            lote_signer_file.set(Some((doc.name().to_owned(), doc.bytes().to_vec())));
                                        }
                                        busy.set(false);
                                    });
                                },
                                {tr(es, "Cargar certificado firmante LoTE…", "Attach LoTE signer cert…")}
                            }
                        }
                        if let Some((ref signer_name, _)) = *lote_signer_file.read() {
                            {
                                let signer_prefix = tr(es, "Firmante: ", "Signer: ");
                                rsx! {
                                    div { class: "actions",
                                        Badge { variant: BadgeVariant::Secondary, "{signer_prefix}{signer_name}" }
                                        Button {
                                            variant: ButtonVariant::Ghost,
                                            size: ButtonSize::Small,
                                            onclick: move |_| lote_signer_file.set(None),
                                            {tr(es, "Quitar", "Clear")}
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some((ref lote_name, ref lote, val_time)) = *standalone_lote.read() {
                        Card {
                            h3 { "{lote_name}" }
                            div { class: "actions",
                                Badge { variant: BadgeVariant::Secondary, "{lote.format:?}" }
                                Badge {
                                    variant: BadgeVariant::Secondary,
                                    {lote.scheme_territory.as_deref().unwrap_or("EU")}
                                }
                                if let Some(seq) = lote.sequence_number {
                                    Badge { variant: BadgeVariant::Outline, "#{seq}" }
                                }
                                Badge {
                                    variant: if lote.signature_verified { BadgeVariant::Success } else { BadgeVariant::Warning },
                                    if lote.signature_verified {
                                        {tr(es, "Firma verificada", "Signature verified")}
                                    } else {
                                        {tr(es, "Sin verificar firma", "Signature unverified")}
                                    }
                                }
                            }
                            dl { class: "details",
                                if let Some(ref op) = lote.scheme_operator_name {
                                    dt { {tr(es, "Operador del esquema", "Scheme operator")} }
                                    dd { class: "wrap-value", "{op}" }
                                }
                                if let Some(ref name) = lote.scheme_name {
                                    dt { {tr(es, "Nombre del esquema", "Scheme name")} }
                                    dd { class: "wrap-value", "{name}" }
                                }
                                if let Some(ref issued) = lote.issue_date_raw {
                                    dt { {tr(es, "Fecha de emisión", "Issue date")} }
                                    dd { "{issued}" }
                                }
                                if let Some(ref next_upd) = lote.next_update_raw {
                                    dt { {tr(es, "Próxima actualización", "Next update")} }
                                    dd { "{next_upd}" }
                                }
                                dt { {tr(es, "Entidades de confianza", "Trusted entities")} }
                                dd { "{lote.trusted_entities.len()}" }
                                dt { {tr(es, "Punteros LoTE", "LoTE pointers")} }
                                dd { "{lote.other_pointers.len()}" }
                            }
                            if !lote.trusted_entities.is_empty() {
                                Collapsible {
                                    title: format!(
                                        "{} ({})",
                                        tr(es, "Entidades de confianza", "Trusted entities"),
                                        lote.trusted_entities.len()
                                    ),
                                    dl { class: "details",
                                        for ent in lote.trusted_entities.iter().take(25) {
                                            dt {
                                                if ent.name.trim().is_empty() {
                                                    {tr(es, "Entidad sin nombre", "Unnamed entity")}
                                                } else {
                                                    "{ent.name}"
                                                }
                                            }
                                            dd { class: "wrap-value",
                                                if es {
                                                    "{ent.services.len()} servicio(s)"
                                                } else {
                                                    "{ent.services.len()} service(s)"
                                                }
                                            }
                                        }
                                    }
                                    if lote.trusted_entities.len() > 25 {
                                        p { class: "supporting-text",
                                            if es {
                                                "Mostrando 25 de {lote.trusted_entities.len()} entidades (exporta el informe para ver la lista completa)."
                                            } else {
                                                "Showing 25 of {lote.trusted_entities.len()} entities (export the report for the full list)."
                                            }
                                        }
                                    }
                                }
                            }
                            if on_save_report.is_some() {
                                {
                                    let rec_xml = vec![LoTEAnalysisRecord {
                                        id: lote_name.clone(),
                                        url: lote_name.clone(),
                                        summary: lote.clone(),
                                        validation_time: val_time,
                                    }];
                                    let rec_json = rec_xml.clone();
                                    let stem = sanitize_stem(lote_name);
                                    let stem_j = stem.clone();
                                    rsx! {
                                        div { class: "actions",
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let xml = export_dss_lote_analysis_xml(&rec_xml);
                                                    trigger_save(format!("{stem}-lote-analysis.xml"), "xml", xml.into_bytes());
                                                },
                                                {tr(es, "Exportar DSS LoTE XML…", "Export DSS LoTE XML…")}
                                            }
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let json = export_dss_lote_analysis_json(&rec_json);
                                                    trigger_save(format!("{stem_j}-lote-analysis.json"), "json", json.into_bytes());
                                                },
                                                {tr(es, "Exportar DSS LoTE JSON…", "Export DSS LoTE JSON…")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                TabContent { value: "pdfa".to_owned(),
                    Card {
                        p { class: "supporting-text",
                            {tr(
                                es,
                                "Audita la conformidad estructural ISO 19005-1/-2/-3/-4 (PDF/A-1a..4f): XMP, versión, fuentes incrustadas, espacios de color, transparencia, anotaciones, cifrado, JavaScript y archivos adjuntos.",
                                "Audit ISO 19005-1/-2/-3/-4 (PDF/A-1a..4f) structural conformance: XMP metadata, PDF version, embedded fonts, color spaces, transparency, annotations, encryption, JavaScript, and embedded files.",
                            )}
                        }
                        label { class: "field-label",
                            {tr(es, "Perfil objetivo ISO 19005", "Target ISO 19005 profile")}
                            select {
                                id: "verify-pdfa-profile",
                                class: "dx-input",
                                value: pdfa_target(),
                                disabled: busy(),
                                onchange: move |e: FormEvent| pdfa_target.set(e.value()),
                                option { value: "auto", {tr(es, "Detección automática (XMP)", "Auto-detect (XMP)")} }
                                option { value: "1a", "PDF/A-1a" }
                                option { value: "1b", "PDF/A-1b" }
                                option { value: "2a", "PDF/A-2a" }
                                option { value: "2b", "PDF/A-2b" }
                                option { value: "2u", "PDF/A-2u" }
                                option { value: "3a", "PDF/A-3a" }
                                option { value: "3b", "PDF/A-3b" }
                                option { value: "3u", "PDF/A-3u" }
                                option { value: "4", "PDF/A-4" }
                                option { value: "4e", "PDF/A-4e" }
                                option { value: "4f", "PDF/A-4f" }
                            }
                        }
                        div { class: "actions",
                            Button {
                                variant: ButtonVariant::Primary,
                                size: ButtonSize::Small,
                                id: "verify-inspect-pdfa",
                                disabled: busy(),
                                onclick: move |_| pick_and_audit_pdfa(),
                                {tr(es, "Elegir PDF para auditar…", "Choose PDF to audit…")}
                            }
                            if let Some(pdf_doc) = active_pdf {
                                Button {
                                    variant: ButtonVariant::Outline,
                                    size: ButtonSize::Small,
                                    disabled: busy(),
                                    onclick: move |_| {
                                        run_pdfa_audit(pdf_doc.name().to_owned(), pdf_doc.bytes());
                                    },
                                    {tr(es, "Auditar PDF abierto", "Audit loaded PDF")}
                                }
                            }
                        }
                    }
                    if let Some((ref pdfa_name, ref pdfa_rep)) = *standalone_pdfa.read() {
                        Card {
                            h3 { "{pdfa_name}" }
                            div { class: "actions",
                                Badge {
                                    variant: if pdfa_rep.compliant { BadgeVariant::Success } else { BadgeVariant::Destructive },
                                    if pdfa_rep.compliant {
                                        {tr(es, "PDF/A conforme", "PDF/A compliant")}
                                    } else {
                                        {tr(es, "PDF/A no conforme", "PDF/A non-compliant")}
                                    }
                                }
                                Badge {
                                    variant: BadgeVariant::Secondary,
                                    {pdfa_rep.profile_label().unwrap_or(tr(es, "Sin perfil PDF/A", "NOT_PDFA"))}
                                }
                                Badge { variant: BadgeVariant::Secondary, "PDF {pdfa_rep.pdf_version}" }
                            }
                            p { class: "supporting-text",
                                if es {
                                    "{pdfa_rep.error_count()} errores · {pdfa_rep.warning_count()} avisos · {pdfa_rep.checked_fonts} fuentes · {pdfa_rep.checked_annotations} anotaciones · {pdfa_rep.checked_objects} objetos"
                                } else {
                                    "{pdfa_rep.error_count()} errors · {pdfa_rep.warning_count()} warnings · {pdfa_rep.checked_fonts} fonts · {pdfa_rep.checked_annotations} annotations · {pdfa_rep.checked_objects} objects"
                                }
                            }
                            if !pdfa_rep.findings.is_empty() {
                                dl { class: "details",
                                    for f in pdfa_rep.findings.iter().take(40) {
                                        dt {
                                            if f.severity == PdfASeverity::Error {
                                                {tr(es, "ERROR · ", "ERROR · ")}
                                            } else {
                                                {tr(es, "AVISO · ", "WARN · ")}
                                            }
                                            "{f.clause}"
                                            if let Some((obj, gen)) = f.object_id {
                                                " ({obj} {gen} R)"
                                            }
                                        }
                                        dd { class: "wrap-value", "{f.message}" }
                                    }
                                }
                                if pdfa_rep.findings.len() > 40 {
                                    p { class: "supporting-text",
                                        if es {
                                            "Mostrando 40 de {pdfa_rep.findings.len()} hallazgos (exporta el informe para ver todos)."
                                        } else {
                                            "Showing 40 of {pdfa_rep.findings.len()} findings (export the report to inspect all)."
                                        }
                                    }
                                }
                            }
                            if on_save_report.is_some() {
                                {
                                    let rep_md = pdfa_rep.clone();
                                    let name_md = pdfa_name.clone();
                                    let rep_json = pdfa_rep.clone();
                                    let name_json = pdfa_name.clone();
                                    let stem_md = sanitize_stem(pdfa_name);
                                    let stem_j = stem_md.clone();
                                    rsx! {
                                        div { class: "actions",
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let md = format_pdfa_markdown(&name_md, &rep_md, es);
                                                    trigger_save(format!("{stem_md}-pdfa-audit.md"), "md", md.into_bytes());
                                                },
                                                {tr(es, "Exportar informe PDF/A (.md)…", "Export PDF/A report (.md)…")}
                                            }
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let js = format_pdfa_json(&name_json, &rep_json);
                                                    trigger_save(format!("{stem_j}-pdfa-audit.json"), "json", js.into_bytes());
                                                },
                                                {tr(es, "Exportar informe PDF/A (.json)…", "Export PDF/A report (.json)…")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                TabContent { value: "x509".to_owned(),
                    Card {
                        div { class: "actions",
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                id: "verify-inspect-cert",
                                disabled: busy(),
                                onclick: move |_| inspect_x509_or_ts(false),
                                {tr(es, "Inspeccionar certificado (.cer/.pem)…", "Inspect certificate (.cer/.pem)…")}
                            }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                id: "verify-inspect-ts",
                                disabled: busy(),
                                onclick: move |_| inspect_x509_or_ts(true),
                                {tr(es, "Inspeccionar sello (.tsr/.tst)…", "Inspect timestamp (.tsr/.tst)…")}
                            }
                        }
                    }
                    if let Some((ref cert_name, ref cert_rep)) = *standalone_cert.read() {
                        Card {
                            h3 { "{cert_name}" }
                            p { class: "supporting-text",
                                "{cert_rep.indication.dss_code()}"
                                if let Some(sub) = cert_rep.sub_indication {
                                    " / {sub.dss_code()}"
                                }
                            }
                            if let Some(ref s) = cert_rep.subject {
                                p { class: "wrap-value", strong { {tr(es, "Titular: ", "Subject: ")} } "{s}" }
                            }
                            if let Some(ref i) = cert_rep.issuer {
                                p { class: "wrap-value", strong { {tr(es, "Emisor: ", "Issuer: ")} } "{i}" }
                            }
                            if on_save_report.is_some() {
                                {
                                    let rep_xml = cert_rep.clone();
                                    let name_xml = sanitize_stem(cert_name);
                                    let rep_json = cert_rep.clone();
                                    let name_json = sanitize_stem(cert_name);
                                    rsx! {
                                        div { class: "actions",
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    if let Ok(xml) = export_dss_simple_certificate_report_xml(&rep_xml, &ReportExportOptions::default()) {
                                                        trigger_save(format!("{name_xml}-cert-report.xml"), "xml", xml.into_bytes());
                                                    }
                                                },
                                                {tr(es, "Exportar SimpleCertificateReport XML…", "Export SimpleCertificateReport XML…")}
                                            }
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    if let Ok(js) = export_dss_simple_certificate_report_json(&rep_json, &ReportExportOptions::default()) {
                                                        trigger_save(format!("{name_json}-cert-report.json"), "json", js.into_bytes());
                                                    }
                                                },
                                                {tr(es, "Exportar SimpleCertificateReport JSON…", "Export SimpleCertificateReport JSON…")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some((ref ts_name, ref ts_rep)) = *standalone_ts.read() {
                        Card {
                            h3 { "{ts_name}" }
                            p { class: "supporting-text",
                                "{ts_rep.indication.dss_code()}"
                                if let Some(sub) = ts_rep.sub_indication {
                                    " / {sub.dss_code()}"
                                }
                                " · {ts_rep.timestamp_qualification.short_code()}"
                            }
                            if let Some(gt) = ts_rep.gen_time {
                                p {
                                    strong { {tr(es, "Hora de generación: ", "Generation time: ")} }
                                    "{format_iso8601_time(gt)}"
                                }
                            }
                            if let Some(ref tsa) = ts_rep.tsa_subject {
                                p { class: "wrap-value", strong { "TSA: " } "{tsa}" }
                            }
                            if on_save_report.is_some() {
                                {
                                    let stem = sanitize_stem(ts_name);
                                    let stem_j = stem.clone();
                                    let summary_md = format!(
                                        "# Timestamp report: {ts_name}\n\n- Indication: `{}`{}\n- Qualification: `{}`\n- Generation time: {}\n- TSA: {}\n",
                                        ts_rep.indication.dss_code(),
                                        ts_rep.sub_indication.map(|s| format!(" / `{}`", s.dss_code())).unwrap_or_default(),
                                        ts_rep.timestamp_qualification.short_code(),
                                        ts_rep.gen_time.map(format_iso8601_time).unwrap_or_else(|| "unknown".to_owned()),
                                        ts_rep.tsa_subject.as_deref().unwrap_or("unknown"),
                                    );
                                    let summary_json = format!(
                                        "{{\"filename\":{:?},\"indication\":{:?},\"sub_indication\":{:?},\"qualification\":{:?},\"generation_time\":{:?},\"tsa_subject\":{:?}}}\n",
                                        ts_name,
                                        ts_rep.indication.dss_code(),
                                        ts_rep.sub_indication.map(|s| s.dss_code()),
                                        ts_rep.timestamp_qualification.short_code(),
                                        ts_rep.gen_time.map(format_iso8601_time),
                                        ts_rep.tsa_subject.as_deref(),
                                    );
                                    rsx! {
                                        div { class: "actions",
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    trigger_save(format!("{stem}-timestamp-report.md"), "md", summary_md.as_bytes().to_vec());
                                                },
                                                {tr(es, "Exportar informe (.md)…", "Export report (.md)…")}
                                            }
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    trigger_save(format!("{stem_j}-timestamp-report.json"), "json", summary_json.as_bytes().to_vec());
                                                },
                                                {tr(es, "Exportar JSON…", "Export JSON…")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn indication_variant(indication: ValidationIndication) -> BadgeVariant {
    match indication {
        ValidationIndication::TotalPassed => BadgeVariant::Success,
        ValidationIndication::Indeterminate => BadgeVariant::Warning,
        ValidationIndication::TotalFailed => BadgeVariant::Destructive,
    }
}

fn resolve_status_list(
    parsed: Option<&eaa::TokenStatusList>,
    status_ref: Option<&eaa::SdJwtStatusReference>,
    now: SystemTime,
) -> AttestationStatus {
    match (parsed, status_ref) {
        (Some(sl), Some(sr)) if sl.is_valid_at(now) => match sl.status_at(sr.index) {
            Some(eaa::TokenStatusValue::Valid) => AttestationStatus::Valid,
            Some(eaa::TokenStatusValue::Invalid) => AttestationStatus::Invalid,
            Some(eaa::TokenStatusValue::Suspended) => AttestationStatus::Suspended,
            Some(eaa::TokenStatusValue::ApplicationSpecific(v)) => {
                AttestationStatus::ApplicationSpecific(v)
            }
            None => AttestationStatus::Unknown,
        },
        _ => AttestationStatus::Unknown,
    }
}

pub(super) fn decode_certs_pem_or_der(bytes: &[u8]) -> Vec<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            let mut out = Vec::new();
            let mut rest = text;
            while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
                let after = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
                let Some(end) = after.find("-----END CERTIFICATE-----") else {
                    break;
                };
                let clean: String = after[..end]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if let Ok(der) =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, clean)
                {
                    if !der.is_empty() {
                        out.push(der);
                    }
                }
                rest = &after[end + "-----END CERTIFICATE-----".len()..];
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    if bytes.first() == Some(&0x30) {
        vec![bytes.to_vec()]
    } else {
        Vec::new()
    }
}

fn load_optional_trust_lists(
    raw: Option<&[u8]>,
) -> (
    EtsiValidationPolicy,
    Vec<TrustedListSummary>,
    Vec<LoTESummary>,
) {
    let mut policy = EtsiValidationPolicy {
        require_revocation_check: false,
        ..EtsiValidationPolicy::default()
    };
    let mut tsls = Vec::new();
    let mut lotes = Vec::new();
    let Some(bytes) = raw else {
        return (policy, tsls, lotes);
    };
    if let Ok(tsl) = parse_trusted_list(bytes) {
        policy.trust_anchors.extend(tsl.anchors.clone());
        policy.trusted_lists.push(tsl.clone());
        tsls.push(tsl);
    } else if let Ok(lote) = parse_lote(bytes) {
        lotes.push(lote);
    } else {
        for der in decode_certs_pem_or_der(bytes) {
            if let Some(anchor) = TrustAnchor::from_der(der) {
                policy.trust_anchors.push(anchor);
            }
        }
    }
    (policy, tsls, lotes)
}

fn sanitize_stem(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let stem = base.rsplit_once('.').map(|(s, _)| s).unwrap_or(base);
    let clean: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if clean.is_empty() {
        "report".to_owned()
    } else {
        clean
    }
}

/// Format an ISO 19005 PDF/A conformance audit report as Markdown.
pub(crate) fn format_pdfa_markdown(name: &str, rep: &PdfAAuditReport, es: bool) -> String {
    let mut out = String::new();
    if es {
        out.push_str(&format!("# Auditoría PDF/A — {name}\n\n"));
        out.push_str(&format!(
            "- **Resultado**: {}\n- **Perfil**: {}\n- **Versión PDF**: {}\n- **Errores**: {}\n- **Avisos**: {}\n- **Fuentes revisadas**: {}\n- **Anotaciones revisadas**: {}\n- **Objetos revisados**: {}\n\n",
            if rep.compliant { "Conforme" } else { "No conforme" },
            rep.profile_label().unwrap_or("NOT_PDFA"),
            rep.pdf_version,
            rep.error_count(),
            rep.warning_count(),
            rep.checked_fonts,
            rep.checked_annotations,
            rep.checked_objects,
        ));
    } else {
        out.push_str(&format!("# PDF/A Audit — {name}\n\n"));
        out.push_str(&format!(
            "- **Outcome**: {}\n- **Profile**: {}\n- **PDF Version**: {}\n- **Errors**: {}\n- **Warnings**: {}\n- **Checked fonts**: {}\n- **Checked annotations**: {}\n- **Checked objects**: {}\n\n",
            if rep.compliant { "Compliant" } else { "Non-compliant" },
            rep.profile_label().unwrap_or("NOT_PDFA"),
            rep.pdf_version,
            rep.error_count(),
            rep.warning_count(),
            rep.checked_fonts,
            rep.checked_annotations,
            rep.checked_objects,
        ));
    }
    if !rep.findings.is_empty() {
        out.push_str(if es {
            "## Hallazgos\n\n"
        } else {
            "## Findings\n\n"
        });
        for f in &rep.findings {
            let sev = match (f.severity, es) {
                (PdfASeverity::Error, _) => "ERROR",
                (PdfASeverity::Warning, true) => "AVISO",
                (PdfASeverity::Warning, false) => "WARN",
            };
            let obj = f
                .object_id
                .map(|(o, g)| format!(" ({o} {g} R)"))
                .unwrap_or_default();
            out.push_str(&format!(
                "- **[{sev}]** `{}` ({}){obj}: {}\n",
                f.clause,
                f.category.as_str(),
                f.message
            ));
        }
    }
    out
}

/// Format an ISO 19005 PDF/A conformance audit report as machine-readable JSON.
pub(crate) fn format_pdfa_json(name: &str, rep: &PdfAAuditReport) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!("  \"document\": {},\n", json_escape(name)));
    match rep.profile_label() {
        Some(label) => out.push_str(&format!("  \"profile\": {},\n", json_escape(label))),
        None => out.push_str("  \"profile\": null,\n"),
    }
    out.push_str(&format!("  \"compliant\": {},\n", rep.compliant));
    out.push_str(&format!(
        "  \"pdf_version\": {},\n",
        json_escape(&rep.pdf_version)
    ));
    out.push_str(&format!("  \"error_count\": {},\n", rep.error_count()));
    out.push_str(&format!("  \"warning_count\": {},\n", rep.warning_count()));
    out.push_str(&format!(
        "  \"checked_objects\": {},\n",
        rep.checked_objects
    ));
    out.push_str(&format!("  \"checked_fonts\": {},\n", rep.checked_fonts));
    out.push_str(&format!(
        "  \"checked_annotations\": {},\n",
        rep.checked_annotations
    ));
    out.push_str(&format!(
        "  \"checked_embedded_files\": {},\n",
        rep.checked_embedded_files
    ));
    out.push_str("  \"findings\": [");
    for (idx, f) in rep.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let sev = match f.severity {
            PdfASeverity::Error => "error",
            PdfASeverity::Warning => "warning",
        };
        let obj = match f.object_id {
            Some((o, g)) => json_escape(&format!("{o} {g} R")),
            None => "null".to_owned(),
        };
        out.push_str(&format!(
            "\n    {{\"clause\": {}, \"category\": {}, \"severity\": {}, \"object_id\": {}, \"message\": {}}}",
            json_escape(&f.clause),
            json_escape(f.category.as_str()),
            json_escape(sev),
            obj,
            json_escape(&f.message),
        ));
    }
    if !rep.findings.is_empty() {
        out.push('\n');
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
    out
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_stem_strips_paths_and_special_chars() {
        assert_eq!(sanitize_stem("https://bank.example.eu/"), "report");
        assert_eq!(sanitize_stem("/tmp/eu-lote.json"), "eu-lote");
        assert_eq!(sanitize_stem("my cert (1).pem"), "my_cert__1_");
    }

    #[test]
    fn pdfa_markdown_and_json_formats_localize_and_escape() {
        let rep = PdfAAuditReport {
            declared_profile: None,
            target_flavor: PdfAFlavor::parse_label("2b"),
            compliant: false,
            pdf_version: "1.7".into(),
            checked_objects: 12,
            checked_fonts: 2,
            checked_annotations: 1,
            checked_embedded_files: 0,
            findings: vec![firmica_core::verification::PdfAFinding {
                clause: "6.3.4".into(),
                category: firmica_core::verification::PdfACategory::Fonts,
                severity: PdfASeverity::Error,
                object_id: Some((5, 0)),
                message: "Unembedded \"Helvetica\"".into(),
            }],
        };
        let md_es = format_pdfa_markdown("doc.pdf", &rep, true);
        assert!(md_es.contains("No conforme"));
        assert!(md_es.contains("6.3.4"));
        let json = format_pdfa_json("doc.pdf", &rep);
        assert!(json.contains("\"compliant\": false"));
        assert!(json.contains("Unembedded \\\"Helvetica\\\""));
    }
}
