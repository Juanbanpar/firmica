use super::tr;
use crate::views::home::{BrowserCompletion, BrowserOperation, BrowserRequest};
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_protocol::signing::CertificateStore;
use firmica_protocol::ProtocolVersion;
use ui::{Button, ButtonVariant, Card};

#[derive(Clone, Copy, PartialEq)]
pub(super) struct RequestSummary {
    pub(super) size: usize,
    pub(super) algorithm: &'static str,
    pub(super) format: &'static str,
}

#[derive(Clone, PartialEq)]
pub(super) struct RemoteBatchEndpoints {
    pub(super) presigner_url: String,
    pub(super) postsigner_url: String,
    pub(super) item_count: usize,
    pub(super) cross_origin: bool,
}

fn store_label(store: CertificateStore, spanish: bool) -> &'static str {
    match store {
        CertificateStore::Default => tr(spanish, "Selección local", "Local selection"),
        CertificateStore::Pkcs12 => "PKCS#12 / PFX",
        CertificateStore::Windows => "Windows",
        CertificateStore::Apple => "macOS Keychain",
        CertificateStore::SharedNss => tr(spanish, "NSS compartido", "Shared NSS"),
        CertificateStore::Mozilla => "Mozilla",
        CertificateStore::MozillaWithOs => tr(
            spanish,
            "Mozilla con almacenes del sistema",
            "Mozilla with OS stores",
        ),
        CertificateStore::Pkcs11 => "PKCS#11",
        CertificateStore::Dnie => tr(
            spanish,
            "DNIe (PC/SC directo o PKCS#11)",
            "DNIe (Direct PC/SC or PKCS#11)",
        ),
        CertificateStore::Java => "JKS",
        CertificateStore::JavaCaseExact => "CaseExactJKS",
        CertificateStore::Jceks => "JCEKS",
    }
}

#[component]
pub(super) fn BrowserConsent(
    spanish: bool,
    busy: bool,
    operation: &'static str,
    version: ProtocolVersion,
    origin: String,
    store: CertificateStore,
    #[props(default)] filter_count: usize,
    summary: Option<RequestSummary>,
    #[props(default)] remote_batch: Option<RemoteBatchEndpoints>,
    on_reject: EventHandler<MouseEvent>,
) -> Element {
    let notice = match operation {
        "selectcert" => tr(
            spanish,
            "Si autorizas la selección, esta sesión recibirá únicamente el certificado público elegido. No se firmará ningún documento ni se usará tu clave privada. Comprueba que el origen coincide con el sitio que estás usando.",
            "If you approve, this session will receive only the public certificate you select. No document will be signed and your private key will not be used. Check that the origin matches the site you are using.",
        ),
        "save" => tr(
            spanish,
            "Si autorizas el guardado, Firmica guardará el archivo recibido donde elijas y avisará a esta sesión del navegador. Comprueba que el origen coincide con el sitio que estás usando.",
            "If you approve, Firmica will save the received file where you choose and notify this browser session. Check that the origin matches the site you are using.",
        ),
        "load" => tr(
            spanish,
            "Si autorizas la carga, Firmica enviará el contenido completo de los archivos locales que elijas a esta sesión del navegador. No se usará tu clave privada. Comprueba que el origen coincide con el sitio que estás usando.",
            "If you approve, Firmica will send the complete contents of the local file(s) you select to this browser session. Your private key will not be used. Check that the origin matches the site you are using.",
        ),
        "batch" => tr(
            spanish,
            "Si autorizas el lote, Firmica firmará todos los documentos revisados con el certificado elegido y devolverá el lote firmado a esta sesión. Comprueba que coincide con el sitio que estás usando.",
            "If you approve, Firmica will sign all reviewed documents with the selected certificate and return the signed batch to this session. Check that the origin matches the site you are using.",
        ),
        "signandsave" => tr(
            spanish,
            "Si autorizas la firma, Firmica guardará la copia firmada donde elijas y enviará la firma y el certificado elegido a esta sesión. Comprueba que coincide con el sitio que estás usando.",
            "If you approve, Firmica will save the signed copy where you choose and send the signature and selected certificate to this session. Check that the origin matches the site you are using.",
        ),
        _ => tr(
            spanish,
            "Si autorizas la firma, esta sesión recibirá la firma y el certificado elegido. Comprueba que coincide con el sitio que estás usando.",
            "If you approve, this session will receive the signature and the selected certificate. Check that the origin matches the site you are using.",
        ),
    };
    rsx! {
        Card {
            p { "{notice}" }
            dl { class: "details",
                dt { {tr(spanish, "Origen autorizado", "Authorized origin")} }
                dd { id: "request-origin", class: "technical-value", "{origin}" }
                dt { {tr(spanish, "Operación", "Operation")} } dd { id: "request-operation", "{operation}" }
                dt { {tr(spanish, "Versión del protocolo", "Protocol version")} } dd { id: "request-version", "{version}" }
                if !matches!(operation, "save" | "load") {
                    dt { {tr(spanish, "Almacén solicitado", "Requested certificate store")} }
                    dd { id: "request-store", {store_label(store, spanish)} }
                    if filter_count > 0 {
                        dt { {tr(spanish, "Filtro de certificado", "Certificate filter")} }
                        dd { id: "request-filters",
                            if filter_count == 1 {
                                {tr(spanish, "Activo (1 regla)", "Active (1 rule)")}
                            } else if spanish {
                                "Activo ({filter_count} reglas)"
                            } else {
                                "Active ({filter_count} rules)"
                            }
                        }
                    }
                }
                if let Some(summary) = summary {
                    dt { {tr(spanish, "Documento del navegador", "Browser document")} }
                    dd { id: "request-document-size", "{summary.size} bytes" }
                    dt { {tr(spanish, "Formato", "Format")} } dd { "{summary.format}" }
                    dt { {tr(spanish, "Algoritmo", "Algorithm")} } dd { "{summary.algorithm}" }
                }
                if let Some(remote) = remote_batch {
                    dt { {tr(spanish, "Elementos en el lote remoto", "Remote batch items")} }
                    dd { "{remote.item_count}" }
                    dt { {tr(spanish, "Servidor de prefirma", "Pre-signer endpoint")} }
                    dd { class: "technical-value", "{remote.presigner_url}" }
                    dt { {tr(spanish, "Servidor de postfirma", "Post-signer endpoint")} }
                    dd { class: "technical-value", "{remote.postsigner_url}" }
                    if remote.cross_origin {
                        dt { {tr(spanish, "Aviso de origen cruzado", "Cross-origin warning")} }
                        dd { role: "alert",
                            {tr(
                                spanish,
                                "Los servidores trifásicos del lote pertenecen a un dominio distinto al del sitio web solicitante. Comprueba ambas URLs antes de autorizar.",
                                "The triphase batch endpoints belong to a different host than the requesting website. Verify both URLs before authorizing.",
                            )}
                        }
                    }
                }
            }
            Button { variant: ButtonVariant::Destructive, id: "reject-request", disabled: busy, onclick: move |event| on_reject.call(event), {tr(spanish, "Rechazar", "Reject")} }
        }
    }
}

pub(super) fn browser_reply(
    browser: Option<Signal<Option<BrowserOperation>>>,
) -> Option<async_channel::Sender<ReviewOutcome>> {
    browser.and_then(|browser| {
        browser
            .peek()
            .as_ref()
            .map(|operation| operation.reply.clone())
    })
}

pub(super) fn finish_browser(
    browser: Option<Signal<Option<BrowserOperation>>>,
    completion: Option<Signal<Option<BrowserCompletion>>>,
    reply: Option<async_channel::Sender<ReviewOutcome>>,
    outcome: ReviewOutcome,
) {
    let (Some(mut browser), Some(reply)) = (browser, reply) else {
        return;
    };
    if !browser
        .peek()
        .as_ref()
        .is_some_and(|current| current.reply.same_channel(&reply))
    {
        return;
    }
    let is_sign_and_save = browser
        .peek()
        .as_ref()
        .is_some_and(|current| matches!(current.request, BrowserRequest::SignAndSave(_)));
    let result = match outcome {
        ReviewOutcome::Signed(_) if is_sign_and_save => BrowserCompletion::SignedAndSaved,
        ReviewOutcome::Signed(_) => BrowserCompletion::Sent,
        ReviewOutcome::Batched(_) => BrowserCompletion::BatchSent,
        ReviewOutcome::SelectedCertificate(_) => BrowserCompletion::CertificateSent,
        ReviewOutcome::Saved => BrowserCompletion::FileSaved,
        ReviewOutcome::Loaded(_) => BrowserCompletion::FilesLoaded,
        ReviewOutcome::Rejected => BrowserCompletion::Rejected,
        ReviewOutcome::StoreUnavailable => BrowserCompletion::StoreUnavailable,
        ReviewOutcome::NoCertificates => BrowserCompletion::NoCertificates,
        _ => BrowserCompletion::Failed,
    };
    let delivered = match reply.try_send(outcome) {
        Ok(()) => result,
        Err(async_channel::TrySendError::Closed(_)) => BrowserCompletion::Expired,
        Err(async_channel::TrySendError::Full(_)) => BrowserCompletion::Failed,
    };
    if let Some(mut completion) = completion {
        completion.set(Some(delivered));
    }
    browser.set(None);
}
