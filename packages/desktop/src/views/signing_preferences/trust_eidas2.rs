use crate::{signing_config::SigningConfig, views::file_dialog};
use dioxus::prelude::*;
use firmica_core::preferences::ValidationModelPreference;
use ui::{tr, AppIcon, Button, ButtonSize, ButtonVariant, Card, CheckField, Icon, Input};

#[component]
pub(super) fn TrustEidas2Tab(
    es: bool,
    mut draft: Signal<SigningConfig>,
    mut on_edit: EventHandler<()>,
) -> Element {
    let cfg = draft.read().clone();
    let mut lote_raw = use_signal(|| cfg.eidas2.lote_urls.join("\n"));
    use_effect(move || {
        let model = draft.read().eidas2.lote_urls.clone();
        let parsed: Vec<String> = lote_raw
            .peek()
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if parsed != model {
            lote_raw.set(model.join("\n"));
        }
    });

    let model_value = match cfg.verification.default_validation_model {
        ValidationModelPreference::Shell => "shell",
        ValidationModelPreference::Chain => "chain",
        ValidationModelPreference::Hybrid => "hybrid",
    };

    rsx! {
        Card {
            h2 { {tr(es, "Almacén de confianza y verificación ETSI", "Trust store & ETSI verification")} }
            p { class: "supporting-text",
                {tr(
                    es,
                    "Guarda tus ficheros CA/TSL y certificados firmantes de la EU OJ LOTL para comprobar la confianza y actualizar a B-LT/B-LTA en un solo clic, sin elegir archivos cada vez.",
                    "Persist your CA/TSL files and EU OJ LOTL signing certificates so trust checks and B-LT/B-LTA upgrades work in one click without picking files every time.",
                )}
            }
            div { class: "field-grid",
                label { class: "field-label",
                    {tr(es, "Modelo temporal de validación", "Temporal validation model")}
                    select {
                        id: "prefs-verify-model",
                        class: "dx-input",
                        value: model_value,
                        onchange: move |e: FormEvent| {
                            let next = match e.value().as_str() {
                                "chain" => ValidationModelPreference::Chain,
                                "hybrid" => ValidationModelPreference::Hybrid,
                                _ => ValidationModelPreference::Shell,
                            };
                            draft.write().verification.default_validation_model = next;
                            on_edit.call(());
                        },
                        option { value: "shell", {tr(es, "Shell (estándar europeo)", "Shell (EU standard)")} }
                        option { value: "chain", {tr(es, "Chain (validez en emisión)", "Chain (validity at issuance)")} }
                        option { value: "hybrid", {tr(es, "Híbrido (Shell CA + Chain hoja)", "Hybrid (Shell CA + Chain leaf)")} }
                    }
                }
                label { class: "field-label",
                    {tr(es, "País de lista de confianza UE (LOTL)", "EU Member State territory (LOTL)")}
                    Input {
                        id: "prefs-verify-territory".to_owned(),
                        value: cfg.verification.lotl_territory.clone(),
                        maxlength: "2".to_owned(),
                        placeholder: "ES".to_owned(),
                        oninput: move |e: FormEvent| {
                            let code: String = e
                                .value()
                                .chars()
                                .filter(char::is_ascii_alphabetic)
                                .take(2)
                                .collect::<String>()
                                .to_ascii_uppercase();
                            draft.write().verification.lotl_territory = code;
                            on_edit.call(());
                        },
                    }
                }
            }
            CheckField {
                id: "prefs-verify-aia".to_owned(),
                checked: cfg.verification.auto_aia_fetch,
                on_change: move |checked: bool| {
                    draft.write().verification.auto_aia_fetch = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Descargar certificados intermedios automáticamente mediante AIA (caIssuers)",
                    "Automatically fetch missing intermediate CA certificates via AIA (caIssuers)",
                )}
            }
            CheckField {
                id: "prefs-verify-revocation".to_owned(),
                checked: cfg.verification.online_revocation_default,
                on_change: move |checked: bool| {
                    draft.write().verification.online_revocation_default = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Activar comprobación en línea de revocación (OCSP / CRL) por defecto al verificar confianza",
                    "Enable online revocation checking (OCSP / CRL) by default when checking trust",
                )}
            }

            h3 { {tr(es, "Anclas de confianza CA / TSL guardadas", "Saved CA / Trusted List (TSL) files")} }
            if cfg.verification.trusted_anchor_paths.is_empty() {
                p { class: "supporting-text",
                    {tr(
                        es,
                        "Ningún fichero guardado. Al pulsar «Comprobar confianza» se te pedirá elegir un archivo CA o TSL XML.",
                        "No files saved yet. Clicking “Verify trust” will prompt you to pick a CA or TSL XML file.",
                    )}
                }
            } else {
                ul { class: "saved-asset-list",
                    for (idx, path) in cfg.verification.trusted_anchor_paths.iter().enumerate() {
                        li { key: "ta-{idx}", class: "saved-template-item",
                            span { class: "technical-value wrap-value", "{path}" }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                aria_label: tr(es, "Quitar archivo de confianza", "Remove trust file"),
                                onclick: move |_| {
                                    let mut guard = draft.write();
                                    if idx < guard.verification.trusted_anchor_paths.len() {
                                        guard.verification.trusted_anchor_paths.remove(idx);
                                    }
                                    on_edit.call(());
                                },
                                AppIcon { icon: Icon::Trash }
                            }
                        }
                    }
                }
            }
            div { class: "actions",
                Button {
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Small,
                    onclick: move |_| {
                        spawn(async move {
                            if let Some(files) = file_dialog()
                                .add_filter("CA / TSL", &["pem", "crt", "cer", "der", "xml"])
                                .pick_files()
                                .await
                            {
                                let mut guard = draft.write();
                                for file in files {
                                    let p = file.path().display().to_string();
                                    if !guard.verification.trusted_anchor_paths.contains(&p)
                                        && guard.verification.trusted_anchor_paths.len() < 32
                                    {
                                        guard.verification.trusted_anchor_paths.push(p);
                                    }
                                }
                                on_edit.call(());
                            }
                        });
                    },
                    AppIcon { icon: Icon::Plus }
                    {tr(es, "Añadir CA / TSL…", "Add CA / TSL file…")}
                }
            }

            h3 { {tr(es, "Certificados firmantes EU OJ LOTL (y pivotes XML)", "EU OJ LOTL signer certificates (and optional pivot XMLs)")} }
            if cfg.verification.lotl_signer_paths.is_empty() {
                p { class: "supporting-text",
                    {tr(
                        es,
                        "Ningún certificado OJ guardado. Al pulsar «Sincronizar EU TSL» se te pedirá seleccionarlos.",
                        "No OJ signer certificates saved yet. Clicking “Sync EU TSL” will prompt you to select them.",
                    )}
                }
            } else {
                ul { class: "saved-asset-list",
                    for (idx, path) in cfg.verification.lotl_signer_paths.iter().enumerate() {
                        li { key: "lotl-{idx}", class: "saved-template-item",
                            span { class: "technical-value wrap-value", "{path}" }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                aria_label: tr(es, "Quitar certificado LOTL", "Remove LOTL file"),
                                onclick: move |_| {
                                    let mut guard = draft.write();
                                    if idx < guard.verification.lotl_signer_paths.len() {
                                        guard.verification.lotl_signer_paths.remove(idx);
                                    }
                                    on_edit.call(());
                                },
                                AppIcon { icon: Icon::Trash }
                            }
                        }
                    }
                }
            }
            div { class: "actions",
                Button {
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Small,
                    onclick: move |_| {
                        spawn(async move {
                            if let Some(files) = file_dialog()
                                .add_filter("EU OJ Signer / Pivot", &["pem", "crt", "cer", "der", "xml"])
                                .pick_files()
                                .await
                            {
                                let mut guard = draft.write();
                                for file in files {
                                    let p = file.path().display().to_string();
                                    if !guard.verification.lotl_signer_paths.contains(&p)
                                        && guard.verification.lotl_signer_paths.len() < 32
                                    {
                                        guard.verification.lotl_signer_paths.push(p);
                                    }
                                }
                                on_edit.call(());
                            }
                        });
                    },
                    AppIcon { icon: Icon::Plus }
                    {tr(es, "Añadir firmante OJ / pivote…", "Add OJ signer / pivot…")}
                }
            }

            label { class: "field-label",
                {tr(es, "Política de validación XML por defecto (ETSI / DSS, opcional)", "Default XML validation policy path (ETSI / DSS, optional)")}
                div { class: "actions",
                    Input {
                        id: "prefs-verify-policy-xml".to_owned(),
                        value: cfg.verification.default_policy_xml_path.clone(),
                        placeholder: tr(es, "Vacío = política ETSI EN 319 102-1 integrada", "Empty = built-in ETSI EN 319 102-1 policy").to_owned(),
                        oninput: move |e: FormEvent| {
                            draft.write().verification.default_policy_xml_path = e.value();
                            on_edit.call(());
                        },
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        onclick: move |_| {
                            spawn(async move {
                                if let Some(file) = file_dialog()
                                    .add_filter("XML Policy", &["xml"])
                                    .pick_file()
                                    .await
                                {
                                    draft.write().verification.default_policy_xml_path =
                                        file.path().display().to_string();
                                    on_edit.call(());
                                }
                            });
                        },
                        {tr(es, "Elegir…", "Browse…")}
                    }
                }
            }
        }

        Card {
            h2 { {tr(es, "eIDAS 2.0, post-cuántica y catálogo TS 119 322", "eIDAS 2.0, post-quantum & TS 119 322 catalog")} }
            CheckField {
                id: "prefs-eidas2-pqc".to_owned(),
                checked: cfg.eidas2.allow_pqc_algorithms,
                on_change: move |checked: bool| {
                    draft.write().eidas2.allow_pqc_algorithms = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Permitir algoritmos post-cuánticos NIST FIPS 204 (ML-DSA) y FIPS 205 (SLH-DSA) al validar",
                    "Allow NIST FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) post-quantum algorithms during validation",
                )}
            }
            CheckField {
                id: "prefs-eidas2-qwac-rev".to_owned(),
                checked: cfg.eidas2.qwac_require_revocation,
                on_change: move |checked: bool| {
                    draft.write().eidas2.qwac_require_revocation = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Exigir comprobación de revocación en sondas QWAC (1-QWAC / 2-QWAC)",
                    "Require revocation verification during live QWAC probes (1-QWAC / 2-QWAC)",
                )}
            }
            label { class: "field-label",
                {tr(es, "Catálogo de algoritmos ETSI TS 119 322 (XML o JSON, opcional)", "ETSI TS 119 322 crypto suite catalog (XML or JSON, optional)")}
                div { class: "actions",
                    Input {
                        id: "prefs-eidas2-suite".to_owned(),
                        value: cfg.eidas2.crypto_suite_path.clone(),
                        placeholder: tr(es, "Vacío = catálogo ETSI TS 119 312 integrado", "Empty = built-in ETSI TS 119 312 catalog").to_owned(),
                        oninput: move |e: FormEvent| {
                            draft.write().eidas2.crypto_suite_path = e.value();
                            on_edit.call(());
                        },
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        onclick: move |_| {
                            spawn(async move {
                                if let Some(file) = file_dialog()
                                    .add_filter("TS 119 322 Suite", &["xml", "json"])
                                    .pick_file()
                                    .await
                                {
                                    draft.write().eidas2.crypto_suite_path =
                                        file.path().display().to_string();
                                    on_edit.call(());
                                }
                            });
                        },
                        {tr(es, "Elegir…", "Browse…")}
                    }
                }
            }
            label { class: "field-label",
                {tr(es, "URLs LoTE / LoLoTE (ETSI TS 119 602, una URL https:// por línea)", "LoTE / LoLoTE URLs (ETSI TS 119 602, one https:// URL per line)")}
                textarea {
                    id: "prefs-eidas2-lote-urls",
                    class: "dx-input",
                    rows: "3",
                    value: lote_raw(),
                    placeholder: "https://ec.europa.eu/lote/pid-providers.json",
                    oninput: move |e: FormEvent| {
                        let raw = e.value();
                        let urls: Vec<String> = raw
                            .lines()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .collect();
                        lote_raw.set(raw);
                        draft.write().eidas2.lote_urls = urls;
                        on_edit.call(());
                    },
                }
            }
        }
    }
}
