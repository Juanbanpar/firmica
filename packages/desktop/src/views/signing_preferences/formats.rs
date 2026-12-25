use crate::signing_config::{
    CustomPolicyEntry, MultisignOperation, SigningConfig, XadesModeConfig,
};
use dioxus::prelude::*;
use firmica_signing::format::is_valid_oid;
use std::collections::BTreeMap;
use ui::{tr, Card, CheckField, Input};

fn oid_compatible_policies(
    policies: &BTreeMap<String, CustomPolicyEntry>,
) -> Vec<(String, String)> {
    policies
        .iter()
        .filter(|(_, entry)| {
            let trimmed = entry.identifier.trim();
            let stripped = trimmed
                .strip_prefix("urn:oid:")
                .or_else(|| trimmed.strip_prefix("URN:OID:"))
                .unwrap_or(trimmed);
            is_valid_oid(stripped)
        })
        .map(|(slug, entry)| {
            let label = if entry.description.trim().is_empty() {
                format!("{slug} ({})", entry.identifier)
            } else {
                format!("{} [{slug}]", entry.description.trim())
            };
            (slug.clone(), label)
        })
        .collect()
}

fn all_custom_policies(policies: &BTreeMap<String, CustomPolicyEntry>) -> Vec<(String, String)> {
    policies
        .iter()
        .map(|(slug, entry)| {
            let label = if entry.description.trim().is_empty() {
                format!("{slug} ({})", entry.identifier)
            } else {
                format!("{} [{slug}]", entry.description.trim())
            };
            (slug.clone(), label)
        })
        .collect()
}

#[component]
fn MultisignRadioGroup(
    es: bool,
    name: &'static str,
    value: MultisignOperation,
    on_change: EventHandler<MultisignOperation>,
) -> Element {
    rsx! {
        fieldset { class: "dx-radio-group",
            legend { {tr(es, "Operación en multifirmas", "Multi-signature operation")} }
            for (opt, label) in [
                (MultisignOperation::Cosign, tr(es, "Cofirma", "Co-sign")),
                (
                    MultisignOperation::CountersignLeafs,
                    tr(
                        es,
                        "Contrafirma (únicamente de los nodos hoja)",
                        "Countersign (leaf nodes only)",
                    ),
                ),
                (
                    MultisignOperation::CountersignTree,
                    tr(es, "Contrafirma (de todo el árbol)", "Countersign (full tree)"),
                ),
            ] {
                label { class: "dx-radio-item",
                    input {
                        r#type: "radio",
                        name,
                        value: opt.as_str(),
                        checked: value == opt,
                        onchange: move |_| on_change.call(opt),
                    }
                    "{label}"
                }
            }
        }
    }
}

#[component]
pub(super) fn PadesTab(
    es: bool,
    mut draft: Signal<SigningConfig>,
    mut on_edit: EventHandler<()>,
) -> Element {
    let cfg = draft.read().clone();
    let custom = oid_compatible_policies(&cfg.policies);
    rsx! {
        Card {
            h2 { {tr(es, "Firmas PAdES (PDF)", "PAdES (PDF) signatures")} }
            label { class: "field-label",
                {tr(es, "Política de firma por defecto", "Default signature policy")}
                select {
                    id: "prefs-pades-policy",
                    class: "dx-input",
                    value: cfg.pades.policy.clone(),
                    onchange: move |e: FormEvent| {
                        draft.write().pades.policy = e.value();
                        on_edit.call(());
                    },
                    option { value: "none", {tr(es, "Ninguna política", "No policy")} }
                    option { value: "age_19", {tr(es, "Política de firma de la AGE 1.9", "Spanish AGE v1.9 policy")} }
                    option { value: "age_18", {tr(es, "Política de firma de la AGE 1.8", "Spanish AGE v1.8 policy")} }
                    for (slug, label) in custom {
                        option { key: "pades-pol-{slug}", value: slug, "{label}" }
                    }
                }
            }
            p { class: "supporting-text",
                {tr(
                    es,
                    "PAdES/CMS requiere identificadores de política en formato OID. Las políticas personalizadas basadas en OID definidas en la pestaña Almacenes y políticas aparecen aquí.",
                    "PAdES/CMS requires OID policy identifiers. Custom OID-based policies defined in the Keystores & policies tab appear here.",
                )}
            }
            CheckField {
                id: "prefs-pades-visible".to_owned(),
                checked: cfg.pades.visible_by_default,
                on_change: move |checked: bool| {
                    draft.write().pades.visible_by_default = checked;
                    on_edit.call(());
                },
                {tr(es, "Hacer visible la firma dentro del PDF por defecto", "Make visible PDF signature active by default")}
            }
            CheckField {
                id: "prefs-pades-certified".to_owned(),
                checked: cfg.pades.allow_certified,
                on_change: move |checked: bool| {
                    draft.write().pades.allow_certified = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Permitir firmar PDF certificados (/DocMDP /P 2 y /P 3; /P 1 se rechaza siempre)",
                    "Allow signing certified PDFs (/DocMDP /P 2 and /P 3; /P 1 is always rejected)",
                )}
            }
            div { class: "field-grid",
                label { class: "field-label",
                    {tr(es, "Motivo de firma (/Reason)", "Default reason (/Reason)")}
                    Input {
                        id: "prefs-pades-reason".to_owned(),
                        value: cfg.pades.default_reason.clone(),
                        placeholder: tr(es, "Opcional", "Optional").to_owned(),
                        oninput: move |e: FormEvent| {
                            draft.write().pades.default_reason = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "Ubicación (/Location)", "Default location (/Location)")}
                    Input {
                        id: "prefs-pades-location".to_owned(),
                        value: cfg.pades.default_location.clone(),
                        placeholder: tr(es, "Opcional", "Optional").to_owned(),
                        oninput: move |e: FormEvent| {
                            draft.write().pades.default_location = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "Contacto (/ContactInfo)", "Default contact (/ContactInfo)")}
                    Input {
                        id: "prefs-pades-contact".to_owned(),
                        value: cfg.pades.default_contact.clone(),
                        placeholder: tr(es, "Opcional", "Optional").to_owned(),
                        oninput: move |e: FormEvent| {
                            draft.write().pades.default_contact = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "Plantilla de firma visible", "Visible signature template")}
                    Input {
                        id: "prefs-pades-template".to_owned(),
                        value: cfg.pades.default_template.clone(),
                        placeholder: "Firmado por $$SUBJECTCN$$ el $$SIGNDATE=dd/MM/yyyy$$".to_owned(),
                        oninput: move |e: FormEvent| {
                            draft.write().pades.default_template = e.value();
                            on_edit.call(());
                        },
                    }
                }
            }
        }
    }
}

#[component]
pub(super) fn CadesTab(
    es: bool,
    mut draft: Signal<SigningConfig>,
    mut on_edit: EventHandler<()>,
) -> Element {
    let cfg = draft.read().clone();
    let custom = oid_compatible_policies(&cfg.policies);
    rsx! {
        Card {
            h2 { {tr(es, "Firmas CAdES", "CAdES signatures")} }
            label { class: "field-label",
                {tr(es, "Política de firma por defecto", "Default signature policy")}
                select {
                    id: "prefs-cades-policy",
                    class: "dx-input",
                    value: cfg.cades.policy.clone(),
                    onchange: move |e: FormEvent| {
                        draft.write().cades.policy = e.value();
                        on_edit.call(());
                    },
                    option { value: "none", {tr(es, "Ninguna política", "No policy")} }
                    option { value: "age_19", {tr(es, "Política de firma de la AGE 1.9", "Spanish AGE v1.9 policy")} }
                    option { value: "age_18", {tr(es, "Política de firma de la AGE 1.8", "Spanish AGE v1.8 policy")} }
                    for (slug, label) in custom {
                        option { key: "cades-pol-{slug}", value: slug, "{label}" }
                    }
                }
            }
            CheckField {
                id: "prefs-cades-attached".to_owned(),
                checked: cfg.cades.attached,
                on_change: move |checked: bool| {
                    draft.write().cades.attached = checked;
                    on_edit.call(());
                },
                {tr(
                    es,
                    "Incluir una copia de los datos firmados en la propia firma (attached / implícita)",
                    "Include a copy of the signed data inside the signature (attached / implicit)",
                )}
            }
            MultisignRadioGroup {
                es,
                name: "prefs-cades-multisign",
                value: cfg.cades.multisign_operation,
                on_change: move |op: MultisignOperation| {
                    draft.write().cades.multisign_operation = op;
                    on_edit.call(());
                },
            }
        }
    }
}

#[component]
pub(super) fn XadesTab(
    es: bool,
    mut draft: Signal<SigningConfig>,
    mut on_edit: EventHandler<()>,
) -> Element {
    let cfg = draft.read().clone();
    let custom = all_custom_policies(&cfg.policies);
    rsx! {
        Card {
            h2 { {tr(es, "Firmas XAdES", "XAdES signatures")} }
            div { class: "field-grid",
                label { class: "field-label",
                    {tr(es, "Política de firma por defecto", "Default signature policy")}
                    select {
                        id: "prefs-xades-policy",
                        class: "dx-input",
                        value: cfg.xades.policy.clone(),
                        onchange: move |e: FormEvent| {
                            draft.write().xades.policy = e.value();
                            on_edit.call(());
                        },
                        option { value: "none", {tr(es, "Ninguna política", "No policy")} }
                        option { value: "age_19", {tr(es, "Política de firma de la AGE 1.9", "Spanish AGE v1.9 policy")} }
                        option { value: "age_18", {tr(es, "Política de firma de la AGE 1.8", "Spanish AGE v1.8 policy")} }
                        for (slug, label) in custom {
                            option { key: "xades-pol-{slug}", value: slug, "{label}" }
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Formato de firma XAdES", "XAdES packaging mode")}
                    select {
                        id: "prefs-xades-mode",
                        class: "dx-input",
                        value: cfg.xades.mode.as_str(),
                        onchange: move |e: FormEvent| {
                            let mode = match e.value().as_str() {
                                "enveloped" => XadesModeConfig::Enveloped,
                                "enveloping" => XadesModeConfig::Enveloping,
                                _ => XadesModeConfig::Detached,
                            };
                            draft.write().xades.mode = mode;
                            on_edit.call(());
                        },
                        option { value: "detached", {tr(es, "XAdES separado interno (Internally Detached)", "XAdES Internally Detached")} }
                        option { value: "enveloped", {tr(es, "XAdES en el XML (Enveloped)", "XAdES Enveloped")} }
                        option { value: "enveloping", {tr(es, "XAdES envolvente (Enveloping)", "XAdES Enveloping")} }
                    }
                }
            }
            MultisignRadioGroup {
                es,
                name: "prefs-xades-multisign",
                value: cfg.xades.multisign_operation,
                on_change: move |op: MultisignOperation| {
                    draft.write().xades.multisign_operation = op;
                    on_edit.call(());
                },
            }
            h3 { {tr(es, "Metadatos de firma (<xades:SignatureProductionPlace>)", "Signature metadata (<xades:SignatureProductionPlace>)")} }
            div { class: "field-grid",
                label { class: "field-label",
                    {tr(es, "Ciudad en la que se realiza la firma", "City")}
                    Input {
                        id: "prefs-xades-city".to_owned(),
                        value: cfg.xades.production_city.clone(),
                        oninput: move |e: FormEvent| {
                            draft.write().xades.production_city = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "Provincia en la que se realiza la firma", "State / Province")}
                    Input {
                        id: "prefs-xades-province".to_owned(),
                        value: cfg.xades.production_province.clone(),
                        oninput: move |e: FormEvent| {
                            draft.write().xades.production_province = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "Código postal", "Postal code")}
                    Input {
                        id: "prefs-xades-postal".to_owned(),
                        value: cfg.xades.production_postal_code.clone(),
                        oninput: move |e: FormEvent| {
                            draft.write().xades.production_postal_code = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "País", "Country")}
                    Input {
                        id: "prefs-xades-country".to_owned(),
                        value: cfg.xades.production_country.clone(),
                        oninput: move |e: FormEvent| {
                            draft.write().xades.production_country = e.value();
                            on_edit.call(());
                        },
                    }
                }
            }
            label { class: "field-label",
                {tr(es, "Cargo atribuido al firmante (<xades:ClaimedRole>)", "Signer claimed role (<xades:ClaimedRole>)")}
                Input {
                    id: "prefs-xades-role".to_owned(),
                    value: cfg.xades.claimed_role.clone(),
                    placeholder: tr(es, "Opcional", "Optional").to_owned(),
                    oninput: move |e: FormEvent| {
                        draft.write().xades.claimed_role = e.value();
                        on_edit.call(());
                    },
                }
            }
        }
    }
}

#[component]
pub(super) fn FacturaeTab(
    es: bool,
    mut draft: Signal<SigningConfig>,
    mut on_edit: EventHandler<()>,
) -> Element {
    let cfg = draft.read().clone();
    let custom = all_custom_policies(&cfg.policies);
    rsx! {
        Card {
            h2 { {tr(es, "Factura Electrónica (FacturaE 3.0–3.2.2)", "Electronic Invoice (FacturaE 3.0–3.2.2)")} }
            p { class: "supporting-text",
                {tr(
                    es,
                    "Genera firmas XAdES-EPES enveloped conformes a FACe con KeyInfo firmado, KeyValue y verificación previa de la raíz y espacio de nombres FacturaE.",
                    "Produces FACe-compatible enveloped XAdES-EPES signatures with signed KeyInfo, KeyValue, and FacturaE root/namespace preflight checks.",
                )}
            }
            div { class: "field-grid",
                label { class: "field-label",
                    {tr(es, "Política de firma FacturaE", "FacturaE signature policy")}
                    select {
                        id: "prefs-facturae-policy",
                        class: "dx-input",
                        value: cfg.facturae.policy.clone(),
                        onchange: move |e: FormEvent| {
                            draft.write().facturae.policy = e.value();
                            on_edit.call(());
                        },
                        option { value: "facturae_31", {tr(es, "Política de Factura Electrónica 3.1", "FacturaE 3.1 Policy")} }
                        option { value: "facturae_30", {tr(es, "Política de Factura Electrónica 3.0", "FacturaE 3.0 Policy")} }
                        option { value: "none", {tr(es, "Ninguna política", "No policy")} }
                        for (slug, label) in custom {
                            option { key: "fe-pol-{slug}", value: slug, "{label}" }
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "Papel del firmante de la factura", "Invoice signer role")}
                    select {
                        id: "prefs-facturae-role",
                        class: "dx-input",
                        value: cfg.facturae.role.clone(),
                        onchange: move |e: FormEvent| {
                            draft.write().facturae.role = e.value();
                            on_edit.call(());
                        },
                        option { value: "emisor", {tr(es, "Emisor (proveedor)", "Supplier (emisor)")} }
                        option { value: "receptor", {tr(es, "Receptor (cliente)", "Customer (receptor)")} }
                        option { value: "tercero", {tr(es, "Tercero", "Third party (tercero)")} }
                    }
                }
            }
            h3 { {tr(es, "Metadatos de las firmas", "Signature production place")} }
            div { class: "field-grid",
                label { class: "field-label",
                    {tr(es, "Ciudad en la que se realiza la firma", "City")}
                    Input {
                        id: "prefs-facturae-city".to_owned(),
                        value: cfg.facturae.production_city.clone(),
                        oninput: move |e: FormEvent| {
                            draft.write().facturae.production_city = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "Provincia en la que se realiza la firma", "State / Province")}
                    Input {
                        id: "prefs-facturae-province".to_owned(),
                        value: cfg.facturae.production_province.clone(),
                        oninput: move |e: FormEvent| {
                            draft.write().facturae.production_province = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "Código postal", "Postal code")}
                    Input {
                        id: "prefs-facturae-postal".to_owned(),
                        value: cfg.facturae.production_postal_code.clone(),
                        oninput: move |e: FormEvent| {
                            draft.write().facturae.production_postal_code = e.value();
                            on_edit.call(());
                        },
                    }
                }
                label { class: "field-label",
                    {tr(es, "País", "Country")}
                    Input {
                        id: "prefs-facturae-country".to_owned(),
                        value: cfg.facturae.production_country.clone(),
                        oninput: move |e: FormEvent| {
                            draft.write().facturae.production_country = e.value();
                            on_edit.call(());
                        },
                    }
                }
            }
        }
    }
}
