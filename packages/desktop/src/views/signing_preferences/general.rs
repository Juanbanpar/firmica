use crate::{
    signing_config::{FileFormatChoice, SigningConfig},
    views::file_dialog,
    Route,
};
use dioxus::prelude::*;
use firmica_core::preferences::{LanguagePreference, OverwriteBehavior, SignatureLevel};
use firmica_signing::SignatureAlgorithm;
use ui::{
    algorithm_name, t, tr, use_language_control, AppIcon, Button, ButtonSize, ButtonVariant, Card,
    CheckField, Icon, Input, Item, Locale, TextKey,
};

fn parse_file_format(raw: &str, fallback: FileFormatChoice) -> FileFormatChoice {
    match raw {
        "pades" => FileFormatChoice::Pades,
        "cades" => FileFormatChoice::Cades,
        "xades_enveloped" => FileFormatChoice::XadesEnveloped,
        "xades_enveloping" => FileFormatChoice::XadesEnveloping,
        "xades_detached" => FileFormatChoice::XadesDetached,
        "facturae" => FileFormatChoice::Facturae,
        "asic_s_cades" => FileFormatChoice::AsicSCades,
        "asic_s_xades" => FileFormatChoice::AsicSXades,
        "asic_e_cades" => FileFormatChoice::AsicECades,
        "asic_e_xades" => FileFormatChoice::AsicEXades,
        "jades_flattened" => FileFormatChoice::JadesFlattened,
        "jades_general" => FileFormatChoice::JadesGeneral,
        "jades_compact" => FileFormatChoice::JadesCompact,
        "cbades_attached" => FileFormatChoice::CbadesAttached,
        "cbades_detached" => FileFormatChoice::CbadesDetached,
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
        FileFormatChoice::AsicSCades => "ASiC-S (CAdES)",
        FileFormatChoice::AsicSXades => "ASiC-S (XAdES)",
        FileFormatChoice::AsicECades => "ASiC-E (CAdES)",
        FileFormatChoice::AsicEXades => "ASiC-E (XAdES)",
        FileFormatChoice::JadesFlattened => "JAdES Flattened JSON",
        FileFormatChoice::JadesGeneral => "JAdES General JSON",
        FileFormatChoice::JadesCompact => "JAdES Compact",
        FileFormatChoice::CbadesAttached => "CB-AdES (COSE Attached)",
        FileFormatChoice::CbadesDetached => "CB-AdES (COSE Detached)",
    }
}

#[component]
pub(super) fn GeneralTab(
    es: bool,
    mut draft: Signal<SigningConfig>,
    mut on_edit: EventHandler<()>,
) -> Element {
    let cfg = draft.read().clone();
    let lang_control = use_language_control();
    let locale = lang_control.locale();
    let active_language = lang_control.preference();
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
            h2 { {tr(es, "Flujo diario y archivos de salida", "Everyday workflow & output files")} }
            p { class: "supporting-text",
                {tr(
                    es,
                    "Personaliza el nivel de firma por defecto, cómo se nombran los archivos firmados y si Firmica recuerda tu certificado entre firmas.",
                    "Customize default signature level, output filename pattern, and whether Firmica remembers your selected certificate between signatures.",
                )}
            }
            div { class: "field-grid",
                label { class: "field-label",
                    {t(locale, TextKey::PreferencesLanguage)}
                    select {
                        id: "prefs-general-language",
                        class: "dx-input",
                        disabled: !lang_control.loaded(),
                        value: active_language.as_str(),
                        onchange: move |e: FormEvent| {
                            let next = LanguagePreference::from_code(&e.value())
                                .unwrap_or(LanguagePreference::System);
                            lang_control.set(next);
                        },
                        for option_lang in LanguagePreference::ALL {
                            {
                                let option_label = match option_lang {
                                    LanguagePreference::System => {
                                        t(locale, TextKey::PreferencesLanguageSystem)
                                    }
                                    other => Locale::from_preference(other, locale).native_name(),
                                };
                                rsx! {
                                    option {
                                        key: "general-lang-{option_lang.as_str()}",
                                        value: option_lang.as_str(),
                                        selected: active_language == option_lang,
                                        "{option_label}"
                                    }
                                }
                            }
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Nivel de firma por defecto (AdES)", "Default signature level (AdES)")}
                    select {
                        id: "prefs-general-level",
                        class: "dx-input",
                        value: cfg.general.default_level.as_str(),
                        onchange: move |e: FormEvent| {
                            let next = match e.value().as_str() {
                                "b_t" => SignatureLevel::BaselineT,
                                "b_lt" => SignatureLevel::BaselineLt,
                                "b_lta" => SignatureLevel::BaselineLta,
                                _ => SignatureLevel::BaselineB,
                            };
                            draft.write().general.default_level = next;
                            on_edit.call(());
                        },
                        option { value: "b_b", {tr(es, "Estándar (B-B)", "Standard (B-B)")} }
                        option { value: "b_t", {tr(es, "Con sello de tiempo (B-T)", "Timestamped (B-T)")} }
                        option { value: "b_lt", {tr(es, "Largo plazo (B-LT)", "Long-term (B-LT)")} }
                        option { value: "b_lta", {tr(es, "Archivado (B-LTA)", "Archival (B-LTA)")} }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Plantilla de nombre de salida", "Output filename template")}
                    Input {
                        id: "prefs-output-template".to_owned(),
                        value: cfg.general.output_filename_template.clone(),
                        placeholder: "{stem}-signed.{ext}".to_owned(),
                        oninput: move |e: FormEvent| {
                            draft.write().general.output_filename_template = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "Si el archivo de destino ya existe", "When destination file already exists")}
                    select {
                        id: "prefs-overwrite-behavior",
                        class: "dx-input",
                        value: match cfg.general.overwrite_behavior {
                            OverwriteBehavior::AutoIncrement => "auto_increment",
                            OverwriteBehavior::Fail => "fail",
                        },
                        onchange: move |e: FormEvent| {
                            draft.write().general.overwrite_behavior = if e.value() == "fail" {
                                OverwriteBehavior::Fail
                            } else {
                                OverwriteBehavior::AutoIncrement
                            };
                            on_edit.call(());
                        },
                        option { value: "auto_increment",
                            {tr(es, "Numerar automáticamente (-2, -3…)", "Auto-number (-2, -3…)")}
                        }
                        option { value: "fail",
                            {tr(es, "Bloquear y avisar (no sobrescribir)", "Block and warn (never overwrite)")}
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Carpeta de salida por defecto (opcional)", "Default output folder (optional)")}
                    div { class: "actions",
                        Input {
                            id: "prefs-output-dir".to_owned(),
                            value: cfg.general.default_output_dir.clone(),
                            placeholder: tr(es, "Preguntar en cada firma", "Ask every time").to_owned(),
                            oninput: move |e: FormEvent| {
                                draft.write().general.default_output_dir = e.value();
                                on_edit.call(());
                            },
                        }
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            onclick: move |_| {
                                spawn(async move {
                                    if let Some(folder) = file_dialog().pick_folder().await {
                                        draft.write().general.default_output_dir =
                                            folder.path().display().to_string();
                                        on_edit.call(());
                                    }
                                });
                            },
                            {tr(es, "Elegir…", "Browse…")}
                        }
                    }
                }
            }
            p { class: "supporting-text",
                {tr(
                    es,
                    "Variables disponibles en la plantilla: {stem} (nombre original), {ext} (extensión), {format} (pades/cades/xades/asice…), {date} (AAAA-MM-DD).",
                    "Template variables: {stem} (original name), {ext} (extension), {format} (pades/cades/xades/asice…), {date} (YYYY-MM-DD).",
                )}
            }
            CheckField {
                id: "prefs-remember-cert".to_owned(),
                checked: cfg.general.remember_last_certificate,
                on_change: move |checked: bool| {
                    draft.write().general.remember_last_certificate = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Recordar el certificado seleccionado entre firmas locales consecutivas (nunca guarda contraseñas ni PIN)",
                    "Remember the selected certificate across sequential local signatures (passwords and PINs are never saved)",
                )}
            }
        }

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
                    {tr(es, "Ficheros JSON", "JSON files")}
                    select {
                        id: "prefs-format-json",
                        class: "dx-input",
                        value: cfg.formats.json.as_str(),
                        onchange: move |e: FormEvent| {
                            draft.write().formats.json = parse_file_format(&e.value(), FileFormatChoice::Cades);
                            on_edit.call(());
                        },
                        for choice in [
                            FileFormatChoice::Cades,
                            FileFormatChoice::JadesFlattened,
                            FileFormatChoice::JadesGeneral,
                            FileFormatChoice::JadesCompact,
                            FileFormatChoice::AsicSCades,
                            FileFormatChoice::AsicECades,
                        ] {
                            option { value: choice.as_str(), {format_option_label(choice, es)} }
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Ficheros CBOR", "CBOR files")}
                    select {
                        id: "prefs-format-cbor",
                        class: "dx-input",
                        value: cfg.formats.cbor.as_str(),
                        onchange: move |e: FormEvent| {
                            draft.write().formats.cbor = parse_file_format(&e.value(), FileFormatChoice::Cades);
                            on_edit.call(());
                        },
                        for choice in [
                            FileFormatChoice::Cades,
                            FileFormatChoice::CbadesAttached,
                            FileFormatChoice::CbadesDetached,
                            FileFormatChoice::AsicSCades,
                            FileFormatChoice::AsicECades,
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
                            FileFormatChoice::AsicSCades,
                            FileFormatChoice::AsicSXades,
                            FileFormatChoice::AsicECades,
                            FileFormatChoice::AsicEXades,
                            FileFormatChoice::JadesFlattened,
                            FileFormatChoice::CbadesAttached,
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
