use crate::{t, tr, use_locale, Badge, BadgeVariant, Card, Locale, PageHeading, TextKey};
use dioxus::prelude::*;

/// Status indicator for one live diagnostic check row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticStatus {
    /// Check passed and component is ready.
    Ok,
    /// Check completed with a non-blocking warning or setup suggestion.
    Warn,
    /// Informational runtime value.
    Info,
    /// Feature or component is unavailable on this device/browser.
    Unavailable,
}

impl DiagnosticStatus {
    fn badge(self, locale: Locale) -> (&'static str, BadgeVariant) {
        match self {
            Self::Ok => (
                t(locale, TextKey::DiagnosticStatusOk),
                BadgeVariant::Success,
            ),
            Self::Warn => (
                t(locale, TextKey::DiagnosticStatusWarning),
                BadgeVariant::Warning,
            ),
            Self::Info => (
                t(locale, TextKey::DiagnosticStatusInfo),
                BadgeVariant::Secondary,
            ),
            Self::Unavailable => (
                t(locale, TextKey::DiagnosticStatusUnavailable),
                BadgeVariant::Outline,
            ),
        }
    }
}

/// One live runtime diagnostic check supplied by the host application.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticCheck {
    /// Short human-readable name of the check.
    pub label: String,
    /// Result status.
    pub status: DiagnosticStatus,
    /// Plain-language detail or remediation guidance.
    pub detail: String,
}

/// Capabilities of the application hosting the diagnostics view.
#[derive(Clone, Copy, PartialEq)]
pub enum Capabilities {
    Desktop,
    Android,
    Ios,
    ReviewOnly,
    Web,
}

/// Show the capabilities and live runtime checks of the running application.
#[component]
pub fn Diagnostics(
    capabilities: Capabilities,
    #[props(default)] checks: Vec<DiagnosticCheck>,
) -> Element {
    let locale = use_locale();
    let es = locale.is_spanish_family();
    let (english, spanish) = match capabilities {
        Capabilities::Desktop => (
            "Sign local documents (PDF/PAdES, CAdES, XAdES, FacturaE, ASiC, JAdES, CB-AdES), verify signatures, PDF/A and eIDAS 2.0 credentials, and connect with browser portals using OS stores, Firefox NSS, PKCS#11 smart cards, direct PC/SC DNIe, or remote QES.",
            "Firma documentos locales (PDF/PAdES, CAdES, XAdES, FacturaE, ASiC, JAdES, CB-AdES), verifica firmas, PDF/A y credenciales eIDAS 2.0, y conecta con portales web mediante el almacén del sistema, Firefox NSS, tarjetas PKCS#11, DNIe directo PC/SC o QES remoto.",
        ),
        Capabilities::Android => (
            "Sign local documents with Android KeyChain, imported PKCS#12 certificates, or contactless Spanish DNIe 3.0/4.0 over NFC, and complete supported AutoScript browser requests.",
            "Firma documentos locales con Android KeyChain, certificados PKCS#12 importados o DNIe 3.0/4.0 sin contacto por NFC, y completa solicitudes compatibles de AutoScript.",
        ),
        Capabilities::Ios => (
            "Sign local documents with certificates imported into Firmica's Keychain or contactless Spanish DNIe 3.0/4.0 over CoreNFC, and complete supported AutoScript browser requests.",
            "Firma documentos locales con certificados importados en el llavero de Firmica o DNIe 3.0/4.0 sin contacto por CoreNFC, y completa solicitudes compatibles de AutoScript.",
        ),
        Capabilities::ReviewOnly => (
            "Review or cancel incoming afirma:// invocations.",
            "Revisa o cancela las invocaciones afirma:// recibidas.",
        ),
        Capabilities::Web => (
            "Verify signatures, PDF/A documents, and eIDAS 2.0 credentials 100% locally in your browser (zero uploads), sign with local .p12/.pfx files in WASM memory, or connect to smart cards and DNIe via Firmica Desktop, Web eID, or WebUSB CCID.",
            "Verifica firmas, documentos PDF/A y credenciales eIDAS 2.0 al 100 % en tu navegador (sin subir archivos), firma con archivos .p12/.pfx en memoria WASM o conecta con tarjetas inteligentes y DNIe mediante Firmica Escritorio, Web eID o WebUSB CCID.",
        ),
    };
    rsx! {
        main { class: "page",
            PageHeading {
                title: t(locale, TextKey::DiagnosticsTitle).to_owned(),
                subtitle: t(locale, TextKey::DiagnosticsSubtitle).to_owned(),
            }
            Card {
                p { {tr(es, spanish, english)} }
                if !checks.is_empty() {
                    ul { class: "diag-list",
                        for check in checks {
                            {
                                let (badge_label, badge_variant) = check.status.badge(locale);
                                rsx! {
                                    li { key: "{check.label}", class: "diag-row",
                                        div { class: "diag-row-main",
                                            span { class: "diag-row-label", "{check.label}" }
                                            span { class: "diag-row-detail", "{check.detail}" }
                                        }
                                        Badge { variant: badge_variant, "{badge_label}" }
                                    }
                                }
                            }
                        }
                    }
                }
                if matches!(
                    capabilities,
                    Capabilities::Desktop | Capabilities::Android | Capabilities::Ios | Capabilities::Web
                ) {
                    p { class: "supporting-text",
                        {tr(
                            es,
                            "La firma comprueba las restricciones locales del certificado. La confianza de la cadena, la revocación y la cualificación legal requieren comprobación frente a listas de confianza (TSL/CA).",
                            "Signing checks local certificate restrictions. Chain trust, revocation, and legal qualification require verification against trusted lists (TSL/CA).",
                        )}
                    }
                }
            }
        }
    }
}
