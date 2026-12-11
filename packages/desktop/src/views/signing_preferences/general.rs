use crate::{
    signing_config::{FileFormatChoice, SigningConfig},
    Route,
};
use dioxus::prelude::*;
use firmica_signing::SignatureAlgorithm;
use ui::{algorithm_name, tr, AppIcon, Card, CheckField, Icon, Input, Item};

fn parse_file_format(raw: &str, fallback: FileFormatChoice) -> FileFormatChoice {
    match raw {
        "pades" => FileFormatChoice::Pades,
        "cades" => FileFormatChoice::Cades,
        "xades_enveloped" => FileFormatChoice::XadesEnveloped,
        "xades_enveloping" => FileFormatChoice::XadesEnveloping,
        "xades_detached" => FileFormatChoice::XadesDetached,
        "facturae" => FileFormatChoice::Facturae,
        _ => fallback,
    }
}

fn format_option_label(choice: FileFormatChoice, es: bool) -> &'static str {
    match choice {
        FileFormatChoice::Pades => "PAdES (PDF)",
        FileFormatChoice::Cades => "CAdES",
        FileFormatChoice::XadesEnveloped => {
            tr(es, "XAdES Enveloped (en el XML)", "XAdES Enveloped")
        }
        FileFormatChoice::XadesEnveloping => "XAdES Enveloping",
        FileFormatChoice::XadesDetached => "XAdES Internally Detached",
        FileFormatChoice::Facturae => "FacturaE",
    }
}

#[component]
pub(super) fn GeneralTab(
    es: bool,
    mut draft: Signal<SigningConfig>,
    mut on_edit: EventHandler<()>,
) -> Element {
    let cfg = draft.read().clone();
    let mut no_proxy_raw = use_signal(|| cfg.network.proxy.no_proxy.join(", "));
    let current_no_proxy = cfg.network.proxy.no_proxy.clone();
    use_effect(move || {
        let model = draft.read().network.proxy.no_proxy.clone();
        let parsed_raw: Vec<String> = no_proxy_raw
            .peek()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if parsed_raw != model {
            no_proxy_raw.set(model.join(", "));
        }
    });
    let _ = current_no_proxy;
    let active_alg_count = if cfg.crypto.allowed_algorithms.is_empty() {
        SignatureAlgorithm::ALL.len()
    } else {
        cfg.crypto.allowed_algorithms.len()
    };

    rsx! {
        Card {
            h2 { {tr(es, "Cripto-agilidad y algoritmos", "Crypto-agility & algorithms")} }
            p { class: "supporting-text",
                {tr(
                    es,
                    "Controla el algoritmo preferido para firma local, el relleno RSA (PKCS#1 v1.5 o RSASSA-PSS), el resumen de sellado de tiempo (TSA), el tamaño mínimo de clave RSA y la lista de algoritmos permitidos.",
                    "Control the preferred local signing digest, RSA padding (PKCS#1 v1.5 or RSASSA-PSS), RFC 3161 TSA imprint digest, minimum RSA key size, and allowed algorithms.",
                )}
            }
            div { class: "field-grid",
                label { class: "field-label",
                    {tr(es, "Algoritmo de huella preferido", "Preferred signature digest")}
                    select {
                        id: "prefs-preferred-digest",
                        class: "dx-input",
                        value: cfg.crypto.preferred_digest.clone(),
                        onchange: move |e: FormEvent| {
                            draft.write().crypto.preferred_digest = e.value();
                            on_edit.call(());
                        },
                        option { value: "sha256", "SHA-256" }
                        option { value: "sha384", "SHA-384" }
                        option { value: "sha512", "SHA-512" }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Relleno RSA preferido", "Preferred RSA padding")}
                    select {
                        id: "prefs-rsa-padding",
                        class: "dx-input",
                        value: cfg.crypto.preferred_rsa_padding.clone(),
                        onchange: move |e: FormEvent| {
                            draft.write().crypto.preferred_rsa_padding = e.value();
                            on_edit.call(());
                        },
                        option { value: "pkcs1v15", "PKCS#1 v1.5 (AutoFirma)" }
                        option { value: "pss", "RSASSA-PSS (RFC 4055)" }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Huella para sellado de tiempo (TSA)", "Timestamp (TSA) imprint digest")}
                    select {
                        id: "prefs-tsa-digest",
                        class: "dx-input",
                        value: cfg.crypto.tsa_digest.clone(),
                        onchange: move |e: FormEvent| {
                            draft.write().crypto.tsa_digest = e.value();
                            on_edit.call(());
                        },
                        option { value: "sha256", "SHA-256" }
                        option { value: "sha384", "SHA-384" }
                        option { value: "sha512", "SHA-512" }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Tamaño mínimo de clave RSA", "Minimum RSA key size")}
                    select {
                        id: "prefs-min-rsa-bits",
                        class: "dx-input",
                        value: cfg.crypto.min_rsa_bits.to_string(),
                        onchange: move |e: FormEvent| {
                            if let Ok(bits) = e.value().parse::<u32>() {
                                draft.write().crypto.min_rsa_bits = bits;
                                on_edit.call(());
                            }
                        },
                        option { value: "2048", "2048 bits" }
                        option { value: "3072", "3072 bits" }
                        option { value: "4096", "4096 bits" }
                    }
                }
            }
            fieldset { class: "dx-radio-group",
                legend { {tr(es, "Algoritmos de firma permitidos", "Allowed signature algorithms")} }
                div { class: "prefs-alg-grid",
                    for alg in SignatureAlgorithm::ALL {
                        {
                            let config_id = alg.as_config_id().to_owned();
                            let checked = cfg.crypto.allowed_algorithms.is_empty()
                                || cfg.crypto.allowed_algorithms.iter().any(|id| id == &config_id);
                            let label = algorithm_name(*alg);
                            let id_for_change = config_id.clone();
                            rsx! {
                                CheckField {
                                    key: "alg-{config_id}",
                                    id: format!("prefs-alg-{config_id}"),
                                    checked,
                                    disabled: checked && active_alg_count <= 1,
                                    on_change: move |next: bool| {
                                        let mut guard = draft.write();
                                        if guard.crypto.allowed_algorithms.is_empty() {
                                            guard.crypto.allowed_algorithms = SignatureAlgorithm::ALL
                                                .iter()
                                                .map(|a| a.as_config_id().to_owned())
                                                .collect();
                                        }
                                        if next {
                                            if !guard.crypto.allowed_algorithms.iter().any(|id| id == &id_for_change) {
                                                guard.crypto.allowed_algorithms.push(id_for_change.clone());
                                            }
                                        } else if guard.crypto.allowed_algorithms.len() > 1 {
                                            guard.crypto.allowed_algorithms.retain(|id| id != &id_for_change);
                                        }
                                        on_edit.call(());
                                    },
                                    "{label}"
                                }
                            }
                        }
                    }
                }
            }
            CheckField {
                id: "prefs-legacy-policy-sha1".to_owned(),
                checked: cfg.crypto.allow_legacy_policy_sha1,
                on_change: move |checked: bool| {
                    draft.write().crypto.allow_legacy_policy_sha1 = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Permitir huellas SHA-1 heredadas para políticas (necesario para AGE 1.8/1.9 y FacturaE 3.0/3.1)",
                    "Allow legacy SHA-1 policy hashes (required for Spanish AGE 1.8/1.9 and FacturaE 3.0/3.1)",
                )}
            }
            CheckField {
                id: "prefs-enforce-browser".to_owned(),
                checked: cfg.crypto.enforce_on_browser,
                on_change: move |checked: bool| {
                    draft.write().crypto.enforce_on_browser = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Aplicar también la política de algoritmos y tamaño RSA mínimo a las llamadas desde el navegador (afirma://)",
                    "Also enforce algorithm allowlist and minimum RSA key size on incoming browser (afirma://) requests",
                )}
            }
        }

        Card {
            h2 { {tr(es, "Formatos de firma por tipo de fichero", "Default signature format per file type")} }
            p { class: "supporting-text",
                {tr(
                    es,
                    "Formato elegido automáticamente al añadir documentos en la firma local.",
                    "Format automatically selected when adding documents for local signing.",
                )}
            }
            div { class: "field-grid",
                label { class: "field-label",
                    {tr(es, "Documentos PDF", "PDF documents")}
                    select {
                        id: "prefs-format-pdf",
                        class: "dx-input",
                        value: cfg.formats.pdf.as_str(),
                        onchange: move |e: FormEvent| {
                            draft.write().formats.pdf = parse_file_format(&e.value(), FileFormatChoice::Pades);
                            on_edit.call(());
                        },
                        for choice in [
                            FileFormatChoice::Pades,
                            FileFormatChoice::Cades,
                            FileFormatChoice::XadesEnveloping,
                            FileFormatChoice::XadesDetached,
                        ] {
                            option { value: choice.as_str(), {format_option_label(choice, es)} }
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Documentos OOXML (Office)", "OOXML documents (Office)")}
                    select {
                        id: "prefs-format-ooxml",
                        class: "dx-input",
                        value: cfg.formats.ooxml.as_str(),
                        onchange: move |e: FormEvent| {
                            draft.write().formats.ooxml = parse_file_format(&e.value(), FileFormatChoice::Cades);
                            on_edit.call(());
                        },
                        for choice in [
                            FileFormatChoice::Cades,
                            FileFormatChoice::XadesEnveloping,
                            FileFormatChoice::XadesDetached,
                        ] {
                            option { value: choice.as_str(), {format_option_label(choice, es)} }
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Facturas electrónicas (FacturaE)", "Electronic invoices (FacturaE)")}
                    select {
                        id: "prefs-format-facturae",
                        class: "dx-input",
                        value: cfg.formats.facturae.as_str(),
                        onchange: move |e: FormEvent| {
                            draft.write().formats.facturae = parse_file_format(&e.value(), FileFormatChoice::Facturae);
                            on_edit.call(());
                        },
                        for choice in [
                            FileFormatChoice::Facturae,
                            FileFormatChoice::XadesEnveloped,
                            FileFormatChoice::Cades,
                        ] {
                            option { value: choice.as_str(), {format_option_label(choice, es)} }
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Ficheros XML genéricos", "Generic XML files")}
                    select {
                        id: "prefs-format-xml",
                        class: "dx-input",
                        value: cfg.formats.xml.as_str(),
                        onchange: move |e: FormEvent| {
                            draft.write().formats.xml = parse_file_format(&e.value(), FileFormatChoice::XadesEnveloped);
                            on_edit.call(());
                        },
                        for choice in [
                            FileFormatChoice::XadesEnveloped,
                            FileFormatChoice::XadesEnveloping,
                            FileFormatChoice::XadesDetached,
                            FileFormatChoice::Cades,
                        ] {
                            option { value: choice.as_str(), {format_option_label(choice, es)} }
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Ficheros ODF (LibreOffice / OpenOffice)", "ODF files (LibreOffice / OpenOffice)")}
                    select {
                        id: "prefs-format-odf",
                        class: "dx-input",
                        value: cfg.formats.odf.as_str(),
                        onchange: move |e: FormEvent| {
                            draft.write().formats.odf = parse_file_format(&e.value(), FileFormatChoice::Cades);
                            on_edit.call(());
                        },
                        for choice in [
                            FileFormatChoice::Cades,
                            FileFormatChoice::XadesEnveloping,
                            FileFormatChoice::XadesDetached,
                        ] {
                            option { value: choice.as_str(), {format_option_label(choice, es)} }
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Resto de ficheros", "All other files")}
                    select {
                        id: "prefs-format-other",
                        class: "dx-input",
                        value: cfg.formats.other.as_str(),
                        onchange: move |e: FormEvent| {
                            draft.write().formats.other = parse_file_format(&e.value(), FileFormatChoice::Cades);
                            on_edit.call(());
                        },
                        for choice in [
                            FileFormatChoice::Cades,
                            FileFormatChoice::XadesEnveloping,
                            FileFormatChoice::XadesDetached,
                        ] {
                            option { value: choice.as_str(), {format_option_label(choice, es)} }
                        }
                    }
                }
            }
        }

        Card {
            h2 { {tr(es, "Configuración de red y proxy", "Network & explicit proxy")} }
            p { class: "supporting-text",
                {tr(
                    es,
                    "Proxy HTTP/HTTPS explícito únicamente para peticiones salientes autorizadas (sellado de tiempo TSA y servidores intermedios). El canal local WSS con el navegador (127.0.0.1) siempre omite el proxy y Firmica nunca lee variables de entorno implícitas.",
                    "Explicit HTTP/HTTPS proxy used only for authorized outbound requests (RFC 3161 TSA and intermediate servlets). Local browser WSS (127.0.0.1) always bypasses the proxy and Firmica never reads ambient environment proxies.",
                )}
            }
            CheckField {
                id: "prefs-proxy-enabled".to_owned(),
                checked: cfg.network.proxy.enabled,
                on_change: move |checked: bool| {
                    draft.write().network.proxy.enabled = checked;
                    on_edit.call(());
                },
                {tr(es, "Usar proxy HTTP/HTTPS explícito", "Use explicit HTTP/HTTPS proxy")}
            }
            div { class: "field-grid",
                label { class: "field-label",
                    {tr(es, "URL del proxy (http:// o https://)", "Proxy URL (http:// or https://)")}
                    Input {
                        id: "prefs-proxy-url".to_owned(),
                        r#type: "url".to_owned(),
                        value: cfg.network.proxy.url.clone(),
                        placeholder: "http://proxy.example.org:8080".to_owned(),
                        oninput: move |e: FormEvent| {
                            draft.write().network.proxy.url = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "Exclusiones (no_proxy, separadas por comas)", "Bypass hosts (no_proxy, comma-separated)")}
                    Input {
                        id: "prefs-proxy-noproxy".to_owned(),
                        value: no_proxy_raw(),
                        placeholder: "localhost, .internal.example".to_owned(),
                        oninput: move |e: FormEvent| {
                            let raw = e.value();
                            let list = raw
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(ToOwned::to_owned)
                                .collect();
                            no_proxy_raw.set(raw);
                            draft.write().network.proxy.no_proxy = list;
                            on_edit.call(());
                        },
                    }
                }
            }
            div { class: "settings-group",
                Link { class: "settings-row", to: Route::BrowserSetup {},
                    Item {
                        label: tr(es, "Certificados de confianza y dominios permitidos", "Browser trust & allowed origins").to_owned(),
                        description: tr(es, "Gestiona el perfil TLS local y los portales autorizados", "Manage local TLS profile and allowed portals").to_owned(),
                    }
                    AppIcon { icon: Icon::Next }
                }
                Link { class: "settings-row", to: Route::TsaSetup {},
                    Item {
                        label: tr(es, "Servidor de sellado de tiempo (TSA)", "Timestamp authority (TSA)").to_owned(),
                        description: tr(es, "Configura el endpoint RFC 3161 y el sellado independiente de PDF", "Configure RFC 3161 endpoint and standalone PDF timestamping").to_owned(),
                    }
                    AppIcon { icon: Icon::Next }
                }
            }
        }
    }
}
