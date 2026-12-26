use crate::{
    signing_config::{
        self, CustomPolicyEntry, DefaultKeystoreSource, SigningConfig, SigningConfigError,
    },
    views::file_dialog,
    Route,
};
use dioxus::prelude::*;
use ui::{
    tr, Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant, Card,
    CheckField, Icon, Input, Item,
};

#[component]
pub(super) fn KeystoreAndPoliciesTab(
    es: bool,
    mut draft: Signal<SigningConfig>,
    mut on_edit: EventHandler<()>,
) -> Element {
    let cfg = draft.read().clone();

    let mut new_slug = use_signal(String::new);
    let mut new_identifier = use_signal(String::new);
    let mut new_hash_alg = use_signal(|| "sha256".to_owned());
    let mut new_hash_b64 = use_signal(String::new);
    let mut new_qualifier = use_signal(String::new);
    let mut new_description = use_signal(String::new);
    let mut builder_error = use_signal(|| None::<String>);
    let mut hashing = use_signal(|| false);

    rsx! {
        Card {
            h2 { {tr(es, "Almacén de claves y filtros de certificados", "Keystores & certificate filters")} }
            label { class: "field-label",
                {tr(es, "Almacén por defecto", "Default certificate store")}
                select {
                    id: "prefs-keystore-default",
                    class: "dx-input",
                    value: cfg.keystore.default_source.as_str(),
                    onchange: move |e: FormEvent| {
                        let source = match e.value().as_str() {
                            "system" => DefaultKeystoreSource::System,
                            "nss" => DefaultKeystoreSource::Nss,
                            "pkcs11" => DefaultKeystoreSource::Pkcs11,
                            "dnie_pcsc" => DefaultKeystoreSource::DniePcsc,
                            "pkcs12" => DefaultKeystoreSource::Pkcs12,
                            "remote_csc" => DefaultKeystoreSource::RemoteCsc,
                            _ => DefaultKeystoreSource::Auto,
                        };
                        draft.write().keystore.default_source = source;
                        on_edit.call(());
                    },
                    option { value: "auto", {tr(es, "Automático (todos los almacenes locales)", "Auto (all local stores)")} }
                    option { value: "system", {tr(es, "Almacén del sistema", "OS system store")} }
                    option { value: "nss", "Firefox / Mozilla NSS" }
                    option { value: "dnie_pcsc", {tr(es, "DNIe directo (PC/SC, sin OpenSC)", "Direct DNIe (PC/SC, no OpenSC)")} }
                    option { value: "pkcs11", {tr(es, "Tarjeta inteligente / PKCS#11", "Smart card / PKCS#11")} }
                    option { value: "pkcs12", {tr(es, "Archivo PKCS#12 (.p12 / .pfx)", "PKCS#12 file (.p12 / .pfx)")} }
                    option { value: "remote_csc", {tr(es, "Firma remota en la nube (CSC v2)", "Cloud remote QES (CSC v2)")} }
                }
            }
            CheckField {
                id: "prefs-keystore-browser".to_owned(),
                checked: cfg.keystore.use_default_for_browser,
                on_change: move |checked: bool| {
                    draft.write().keystore.use_default_for_browser = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Usar también en las llamadas a Firmica desde el navegador (cuando sea compatible)",
                    "Also use for incoming browser calls (when compatible with the requested store)",
                )}
            }
            CheckField {
                id: "prefs-keystore-direct-dnie".to_owned(),
                checked: cfg.keystore.enable_direct_dnie_pcsc,
                on_change: move |checked: bool| {
                    draft.write().keystore.enable_direct_dnie_pcsc = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Habilitar acceso directo al DNIe por PC/SC (contacto y NFC sin OpenSC)",
                    "Enable direct DNIe PC/SC access (contact & NFC, no OpenSC required)",
                )}
            }
            CheckField {
                id: "prefs-keystore-csc-browser".to_owned(),
                checked: cfg.keystore.allow_csc_for_browser,
                on_change: move |checked: bool| {
                    draft.write().keystore.allow_csc_for_browser = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Permitir elegir credenciales remotas CSC API v2 en solicitudes del navegador",
                    "Allow selecting remote CSC API v2 cloud credentials for browser signing requests",
                )}
            }
            h3 { {tr(es, "Filtros de certificados", "Certificate filters")} }
            CheckField {
                id: "prefs-filter-nr".to_owned(),
                checked: cfg.keystore.only_non_repudiation,
                on_change: move |checked: bool| {
                    draft.write().keystore.only_non_repudiation = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Usar solo certificados específicos para firma (atributo nonRepudiation / contentCommitment)",
                    "Only certificates with the nonRepudiation (contentCommitment) key usage",
                )}
            }
            CheckField {
                id: "prefs-filter-pseudonym".to_owned(),
                checked: cfg.keystore.only_pseudonym,
                on_change: move |checked: bool| {
                    draft.write().keystore.only_pseudonym = checked;
                    on_edit.call(());
                },
                {tr(es, "Usar exclusivamente certificados de seudónimo", "Only pseudonym certificates")}
            }
            CheckField {
                id: "prefs-filter-dnie".to_owned(),
                checked: cfg.keystore.hide_dnie_auth,
                on_change: move |checked: bool| {
                    draft.write().keystore.hide_dnie_auth = checked;
                    on_edit.call(());
                },
                {tr(es, "Omitir certificado de autenticación de DNIe", "Hide Spanish DNIe authentication certificate")}
            }
            CheckField {
                id: "prefs-filter-qualified".to_owned(),
                checked: cfg.keystore.only_qualified,
                on_change: move |checked: bool| {
                    draft.write().keystore.only_qualified = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Mostrar solo certificados que declaran cumplimiento cualificado (QCCompliance)",
                    "Only certificates declaring qualified compliance (QCCompliance)",
                )}
            }
            CheckField {
                id: "prefs-filter-expired".to_owned(),
                checked: cfg.keystore.show_expired,
                on_change: move |checked: bool| {
                    draft.write().keystore.show_expired = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Mostrar certificados caducados en el selector (solo visibilidad; firmar con certificados caducados sigue bloqueado)",
                    "Display expired certificates in the picker (visibility only; signing with expired certificates remains blocked)",
                )}
            }
            div { class: "settings-group",
                Link { class: "settings-row", to: Route::Pkcs11Setup {},
                    Item {
                        label: tr(es, "Tarjetas inteligentes y módulos PKCS#11", "Smart cards & PKCS#11 modules").to_owned(),
                    }
                    AppIcon { icon: Icon::Next }
                }
                Link { class: "settings-row", to: Route::NssSetup {},
                    Item {
                        label: tr(es, "Perfil de Firefox / Mozilla NSS", "Firefox / Mozilla NSS profile").to_owned(),
                    }
                    AppIcon { icon: Icon::Next }
                }
                Link { class: "settings-row", to: Route::CscSetup {},
                    Item {
                        label: tr(es, "Firma cualificada remota (CSC API v2)", "Remote QES signing (CSC API v2)").to_owned(),
                    }
                    AppIcon { icon: Icon::Next }
                }
                Link { class: "settings-row", to: Route::PublicCertificates {},
                    Item {
                        label: tr(es, "Ver e importar certificados", "Inspect & import certificates").to_owned(),
                    }
                    AppIcon { icon: Icon::Next }
                }
            }
        }

        Card {
            h2 { {tr(es, "Catálogo de políticas de firma personalizadas", "Custom agile signature policy catalog")} }
            p { class: "supporting-text",
                {tr(
                    es,
                    "Define políticas con SHA-256, SHA-384, SHA-512 (o SHA-1 heredado si está habilitado) y asígnalas desde las pestañas PAdES, CAdES, XAdES o FacturaE. El cálculo de huellas desde archivo se realiza siempre sin conexión.",
                    "Define signature policies using SHA-256, SHA-384, SHA-512 (or legacy SHA-1 if enabled) and select them from the PAdES, CAdES, XAdES, or FacturaE tabs. File hashing runs strictly offline.",
                )}
            }
            if cfg.policies.is_empty() {
                p { class: "supporting-text",
                    {tr(es, "Todavía no hay políticas personalizadas en config.toml.", "No custom policies defined in config.toml yet.")}
                }
            } else {
                ul { class: "saved-asset-list",
                    for (slug, entry) in cfg.policies.iter() {
                        {
                            let slug_del = slug.clone();
                            let alg_upper = entry.hash_algorithm.to_ascii_uppercase();
                            rsx! {
                                li { key: "pol-{slug}", class: "saved-template-item",
                                    div { class: "saved-template-meta",
                                        div { class: "saved-template-title",
                                            strong { "{slug}" }
                                            Badge { variant: BadgeVariant::Secondary, "{alg_upper}" }
                                            if !entry.description.trim().is_empty() {
                                                span { "{entry.description}" }
                                            }
                                        }
                                        div { class: "saved-template-snippet",
                                            "ID: {entry.identifier}\nHash (Base64): {entry.hash_base64}"
                                            if !entry.qualifier.trim().is_empty() {
                                                "\nSPURI: {entry.qualifier}"
                                            }
                                        }
                                    }
                                    Button {
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Small,
                                        aria_label: tr(es, "Eliminar política", "Delete policy"),
                                        onclick: move |_| {
                                            let mut guard = draft.write();
                                            guard.policies.remove(&slug_del);
                                            if guard.pades.policy == slug_del {
                                                guard.pades.policy = "none".into();
                                            }
                                            if guard.cades.policy == slug_del {
                                                guard.cades.policy = "none".into();
                                            }
                                            if guard.xades.policy == slug_del {
                                                guard.xades.policy = "none".into();
                                            }
                                            if guard.facturae.policy == slug_del {
                                                guard.facturae.policy = "facturae_31".into();
                                            }
                                            on_edit.call(());
                                        },
                                        AppIcon { icon: Icon::Trash }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "settings-asset-form",
                h3 { {tr(es, "Añadir política a medida", "Add custom policy")} }
                if let Some(err) = builder_error() {
                    Alert { variant: AlertVariant::Warning, "{err}" }
                }
                div { class: "field-grid",
                    label { class: "field-label",
                        {tr(es, "Identificador corto (slug en config.toml)", "Short slug (config.toml key)")}
                        Input {
                            id: "prefs-policy-slug".to_owned(),
                            value: new_slug(),
                            placeholder: "mi_politica_2026".to_owned(),
                            oninput: move |e: FormEvent| {
                                builder_error.set(None);
                                new_slug.set(e.value());
                            },
                        }
                    }
                    label { class: "field-label",
                        {tr(es, "OID, urn:oid:... o URL de la política", "Policy OID, urn:oid:..., or URL")}
                        Input {
                            id: "prefs-policy-id".to_owned(),
                            value: new_identifier(),
                            placeholder: "urn:oid:2.16.724.1.3.1.1.2.1.9".to_owned(),
                            oninput: move |e: FormEvent| {
                                builder_error.set(None);
                                new_identifier.set(e.value());
                            },
                        }
                    }
                    label { class: "field-label",
                        {tr(es, "Algoritmo de huella de la política", "Policy digest algorithm")}
                        select {
                            id: "prefs-policy-alg",
                            class: "dx-input",
                            value: new_hash_alg(),
                            onchange: move |e: FormEvent| {
                                builder_error.set(None);
                                new_hash_alg.set(e.value());
                            },
                            option { value: "sha256", {tr(es, "SHA-256 (recomendado)", "SHA-256 (recommended)")} }
                            option { value: "sha384", "SHA-384" }
                            option { value: "sha512", "SHA-512" }
                            option { value: "sha1", {tr(es, "SHA-1 (heredado)", "SHA-1 (legacy)")} }
                        }
                    }
                    label { class: "field-label",
                        {tr(es, "Huella digital en Base64", "Base64 policy digest")}
                        Input {
                            id: "prefs-policy-hash".to_owned(),
                            value: new_hash_b64(),
                            placeholder: "Base64...".to_owned(),
                            oninput: move |e: FormEvent| {
                                builder_error.set(None);
                                new_hash_b64.set(e.value());
                            },
                        }
                    }
                    label { class: "field-label",
                        {tr(es, "Calificador URL (SPURI, opcional)", "Qualifier URL (SPURI, optional)")}
                        Input {
                            id: "prefs-policy-qualifier".to_owned(),
                            r#type: "url".to_owned(),
                            value: new_qualifier(),
                            placeholder: "https://example.org/policy.pdf".to_owned(),
                            oninput: move |e: FormEvent| {
                                builder_error.set(None);
                                new_qualifier.set(e.value());
                            },
                        }
                    }
                    label { class: "field-label",
                        {tr(es, "Descripción (opcional)", "Description (optional)")}
                        Input {
                            id: "prefs-policy-desc".to_owned(),
                            value: new_description(),
                            placeholder: tr(es, "Política corporativa", "Organization policy").to_owned(),
                            oninput: move |e: FormEvent| {
                                builder_error.set(None);
                                new_description.set(e.value());
                            },
                        }
                    }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Outline,
                        disabled: hashing(),
                        onclick: move |_| {
                            let alg_str = new_hash_alg();
                            let alg = match signing_config::parse_policy_digest_id(&alg_str) {
                                Ok(alg) => alg,
                                Err(err) => {
                                    builder_error.set(Some(err.to_string()));
                                    return;
                                }
                            };
                            builder_error.set(None);
                            hashing.set(true);
                            spawn(async move {
                                let picked = file_dialog().pick_file().await;
                                if let Some(file) = picked {
                                    let path = file.path().to_owned();
                                    let result = tokio::task::spawn_blocking(move || {
                                        signing_config::hash_policy_file(&path, alg)
                                    })
                                    .await
                                    .unwrap_or(Err(SigningConfigError::InvalidFile));
                                    match result {
                                        Ok(b64) => new_hash_b64.set(b64),
                                        Err(err) => builder_error.set(Some(err.to_string())),
                                    }
                                }
                                hashing.set(false);
                            });
                        },
                        AppIcon { icon: Icon::Document }
                        {tr(es, "Calcular huella desde archivo…", "Hash local policy file…")}
                    }
                    Button {
                        variant: ButtonVariant::Secondary,
                        onclick: move |_| {
                            let slug = new_slug().trim().to_owned();
                            if let Err(err) = signing_config::validate_policy_slug(&slug) {
                                builder_error.set(Some(err.to_string()));
                                return;
                            }
                            let entry = CustomPolicyEntry {
                                identifier: new_identifier().trim().to_owned(),
                                hash_algorithm: new_hash_alg().trim().to_owned(),
                                hash_base64: new_hash_b64().trim().to_owned(),
                                qualifier: new_qualifier().trim().to_owned(),
                                description: new_description().trim().to_owned(),
                            };
                            let (allow_sha1, existing_count, is_update) = {
                                let guard = draft.read();
                                (
                                    guard.crypto.allow_legacy_policy_sha1,
                                    guard.policies.len(),
                                    guard.policies.contains_key(&slug),
                                )
                            };
                            if let Err(err) = signing_config::validate_custom_policy_entry(
                                &slug,
                                &entry,
                                allow_sha1,
                                existing_count,
                                is_update,
                            ) {
                                builder_error.set(Some(err.to_string()));
                                return;
                            }
                            draft.write().policies.insert(slug, entry);
                            new_slug.set(String::new());
                            new_identifier.set(String::new());
                            new_hash_b64.set(String::new());
                            new_qualifier.set(String::new());
                            new_description.set(String::new());
                            builder_error.set(None);
                            on_edit.call(());
                        },
                        AppIcon { icon: Icon::Plus }
                        {tr(es, "Añadir política", "Add policy")}
                    }
                }
            }
        }
    }
}
