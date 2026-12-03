use crate::Card;
use dioxus::prelude::*;

/// Capabilities of the application hosting the diagnostics view.
#[derive(Clone, Copy, PartialEq)]
pub enum Capabilities {
    Desktop,
    Android,
    Ios,
    ReviewOnly,
    Web,
}

/// Show the capabilities of the running application in Spanish and English.
#[component]
pub fn Diagnostics(capabilities: Capabilities) -> Element {
    let (english, spanish) = match capabilities {
        Capabilities::Desktop => (
            "Sign local documents with CAdES, PAdES or XAdES. Browser signing requires local TLS setup, browser trust and your approval. Direct afirma:// invocations allow review and cancellation.",
            "Firma documentos locales con CAdES, PAdES o XAdES. La firma desde el navegador requiere configurar TLS local y la confianza del navegador, y obtener tu aprobación. Las invocaciones afirma:// directas permiten revisar y cancelar la solicitud.",
        ),
        Capabilities::Android => (
            "Sign local documents with an Android KeyChain identity or an imported PKCS#12 identity. For supported AutoScript requests, approve the HTTPS destinations and review the document and certificate before signing.",
            "Firma documentos locales con una identidad de Android KeyChain o una identidad PKCS#12 importada. Para las solicitudes de AutoScript compatibles, aprueba los destinos HTTPS y revisa el documento y el certificado antes de firmar.",
        ),
        Capabilities::Ios => (
            "Sign local documents with an identity imported into Firmica’s Keychain. For supported AutoScript requests, approve the HTTPS destinations and review the document and certificate before signing.",
            "Firma documentos locales con una identidad importada en el llavero de Firmica. Para las solicitudes de AutoScript compatibles, aprueba los destinos HTTPS y revisa el documento y el certificado antes de firmar.",
        ),
        Capabilities::ReviewOnly => (
            "Review or cancel incoming afirma:// invocations.",
            "Revisa o cancela las invocaciones afirma:// recibidas.",
        ),
        Capabilities::Web => (
            "The web build includes the invocation review screen. Use the native app to open afirma:// links or sign a document.",
            "La versión web incluye la pantalla de revisión de invocaciones. Usa la aplicación nativa para abrir enlaces afirma:// o firmar un documento.",
        ),
    };
    rsx! {
        main { class: "page",
            h1 { "Diagnostics / Diagnóstico" }
            Card {
                p { lang: "en", "{english}" }
                p { lang: "es", "{spanish}" }
                if matches!(capabilities, Capabilities::Desktop | Capabilities::Android | Capabilities::Ios) {
                    p { class: "supporting-text", lang: "en", "Signing checks local certificate restrictions. Chain trust, revocation and legal qualification require separate verification." }
                    p { class: "supporting-text", lang: "es", "La firma comprueba las restricciones locales del certificado. La confianza de la cadena, la revocación y la cualificación legal requieren una verificación independiente." }
                }
            }
        }
    }
}
