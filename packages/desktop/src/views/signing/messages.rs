use crate::signing::Error;
use firmica_core::signing::ApprovalError;
use firmica_providers::{Error as ProviderError, WorkerError};
use firmica_validation::Restriction;
use std::path::PathBuf;
use ui::tr;

pub(super) enum Status {
    Idle,
    ReadingDocument,
    Discovering,
    Opening,
    Ready,
    ChoosingDestination { batch: bool },
    Signing,
    UpgradingLtv,
    Cancelling,
    Cancelled,
    Saved(Vec<PathBuf>),
    Failed(Error),
}

impl Status {
    pub(super) fn text(&self, external: bool, spanish: bool) -> String {
        match self {
            Self::Idle => if external {
                tr(
                    spanish,
                    "Selecciona un certificado para revisar la solicitud.",
                    "Choose a certificate to review the request.",
                )
            } else {
                ""
            }
            .to_owned(),
            Self::ReadingDocument => tr(spanish, "Abriendo documento…", "Opening document…").into(),
            Self::Discovering => tr(
                spanish,
                "Buscando certificados…",
                "Looking for certificates…",
            )
            .to_owned(),
            Self::Opening => tr(
                spanish,
                "Abriendo el certificado…",
                "Opening the certificate…",
            )
            .to_owned(),
            Self::Ready => String::new(),
            Self::ChoosingDestination { batch: true } => tr(
                spanish,
                "Elige la carpeta donde guardar los documentos firmados.",
                "Choose the folder where signed documents will be saved.",
            )
            .to_owned(),
            Self::ChoosingDestination { batch: false } => tr(
                spanish,
                "Elige dónde guardar la firma.",
                "Choose where to save the signature.",
            )
            .to_owned(),
            Self::Signing if external => tr(
                spanish,
                "Firmando para el navegador…",
                "Signing for the browser…",
            )
            .to_owned(),
            Self::Signing => tr(spanish, "Firmando y guardando…", "Signing and saving…").to_owned(),
            Self::UpgradingLtv => tr(
                spanish,
                "Incrustando datos de validación a largo plazo (B-LT / B-LTA)…",
                "Embedding long-term validation data (B-LT / B-LTA)…",
            )
            .to_owned(),
            Self::Cancelling => tr(spanish, "Cancelando…", "Cancelling…").to_owned(),
            Self::Cancelled => {
                tr(spanish, "Operación cancelada.", "Operation cancelled.").to_owned()
            }
            Self::Saved(_) => String::new(),
            Self::Failed(error) => error_text(error, spanish),
        }
    }
}

fn error_text(error: &Error, es: bool) -> String {
    match error {
        Error::ReadInput => tr(es, "No se puede leer el archivo seleccionado. Debe ser un archivo normal.", "Cannot read the selected file. It must be a regular file."),
        Error::InputTooLarge => tr(es, "El archivo supera el límite indicado.", "The file exceeds the displayed size limit."),
        Error::TooManyDocuments => tr(es, "Se supera el límite del lote (máximo 20 archivos y 64 MiB en total).", "Batch limit exceeded (up to 20 files and 64 MiB total)."),
        Error::Module(error) => crate::views::pkcs11_setup::error_text(error, es),
        Error::MissingWorker => tr(es, "Falta el componente de certificados. Revisa la instalación de Firmica.", "The certificate worker is missing or unprotected. Check the Firmica installation."),
        Error::Provider(ProviderError::Worker(WorkerError::Import(_))) => tr(es, "No se puede abrir el certificado. Revisa el archivo y la contraseña.", "Cannot open the certificate. Check the file and password."),
        Error::Provider(ProviderError::Worker(WorkerError::TokenModuleChanged)) => tr(es, "El módulo ha cambiado. Autoriza la biblioteca de nuevo en la configuración.", "The module changed. Reauthorize the library in settings."),
        Error::Provider(ProviderError::Worker(WorkerError::TimedOut)) => tr(es, "La operación del proveedor ha superado el tiempo permitido.", "The certificate provider operation timed out."),
        Error::Provider(ProviderError::Worker(WorkerError::TokenAuthentication)) => tr(es, "No se pudo autenticar el token. Comprueba el PIN, el PIN de firma o el lector.", "Token authentication failed. Check the token PIN, signing PIN, or reader."),
        Error::Provider(ProviderError::Worker(WorkerError::TokenPinLocked)) => tr(es, "El PIN de la tarjeta o DNIe está bloqueado (0 intentos restantes). Debes desbloquearlo con el PUK o en un Punto de Actualización del DNIe.", "The smart card or DNIe PIN is blocked (0 attempts remaining). Unlock it using your PUK or at a DNIe update kiosk."),
        Error::Provider(ProviderError::Worker(WorkerError::TokenPinIncorrect { retries_left: Some(1) })) => tr(es, "PIN incorrecto. Queda 1 intento antes de bloquear el DNIe o la tarjeta.", "Incorrect PIN. 1 attempt remaining before the card locks."),
        Error::Provider(ProviderError::Worker(WorkerError::TokenPinIncorrect { retries_left: Some(n) })) => {
            return if es {
                format!("PIN incorrecto. Quedan {n} intentos antes de bloquear el DNIe o la tarjeta.")
            } else {
                format!("Incorrect PIN. {n} attempts remaining before the card locks.")
            };
        }
        Error::Provider(ProviderError::Worker(WorkerError::TokenPinIncorrect { retries_left: None })) => tr(es, "PIN incorrecto. Comprueba el PIN del DNIe o tarjeta inteligente.", "Incorrect PIN. Check your DNIe or smart card PIN."),
        Error::Provider(ProviderError::Worker(WorkerError::TokenCanIncorrect)) => tr(es, "Código CAN incorrecto. Comprueba los 6 dígitos de la esquina inferior derecha del DNIe.", "Incorrect CAN. Check the 6-digit code printed on the bottom-right corner of the DNIe."),
        Error::Provider(ProviderError::Worker(WorkerError::TokenRemoved)) => tr(es, "Se ha retirado el DNIe o la tarjeta del lector. Vuelve a insertarla y pulsa Actualizar.", "The DNIe or smart card was removed from the reader. Reinsert it and press Refresh."),
        Error::Provider(ProviderError::Worker(WorkerError::NssRuntime)) => nss_runtime_unavailable(es),
        Error::Provider(ProviderError::Worker(WorkerError::NssAuthentication)) => tr(es, "La contraseña principal de NSS no desbloqueó la base de datos.", "The NSS primary password did not unlock the database."),
        Error::Provider(ProviderError::NotSigningIdentity) => tr(es, "El certificado no tiene una clave accesible con un mecanismo de firma compatible.", "The certificate has no accessible key with a supported signing mechanism."),
        Error::Provider(ProviderError::AuthenticationRequired) => tr(es, "Desbloquea el almacén de certificados y vuelve a intentarlo.", "Unlock the certificate store and try again."),
        Error::Provider(ProviderError::StaleIdentity) => tr(es, "El certificado seleccionado ha cambiado o ha desaparecido. Actualiza la lista y vuelve a seleccionarlo.", "The selected certificate changed or disappeared. Refresh the list and select it again."),
        Error::Provider(_) => tr(es, "No se pudo completar la operación de certificados de forma segura. No se ha guardado ninguna firma.", "The certificate operation could not complete safely. No signature was saved."),
        Error::Approval(ApprovalError::CertificateRestricted(restrictions)) => {
            return format!("{} {}", tr(es, "Firma bloqueada:", "Signing blocked:"), restrictions.iter().map(|restriction| restriction_text(*restriction, es)).collect::<Vec<_>>().join("; "));
        }
        Error::Approval(ApprovalError::UnsupportedAlgorithm) => tr(es, "El certificado no admite el algoritmo elegido.", "The certificate does not support the chosen algorithm."),
        Error::Approval(ApprovalError::Pades(_)) => tr(es, "No se puede firmar este PDF o su apariencia. Si el PDF tiene contraseña de apertura, introdúcela en las opciones de firma; los PDF bloqueados contra cambios (/P 1) y XFA no se admiten. Comprueba la página, el campo y las coordenadas.", "Cannot sign this PDF or appearance. If the PDF is password-protected, enter its open password in the signature options; no-changes certified (/P 1) and XFA PDFs are unsupported. Check the page, field, and coordinates."),
        Error::Approval(ApprovalError::Xades(_)) => tr(es, "No se puede firmar este XML. Revisa el formato; no se admiten DTD, identificadores duplicados ni firmas XML previas.", "Cannot sign this XML. Check the format; DTDs, duplicate IDs and existing XML signatures are unsupported."),
        Error::Approval(ApprovalError::TimestampFailed) | Error::Timestamp => tr(es, "No se pudo obtener o verificar el sello de tiempo RFC 3161 del servidor TSA. Revisa la URL HTTPS y la conexión; no se ha guardado ninguna firma.", "Could not obtain or verify the RFC 3161 timestamp from the TSA server. Check the HTTPS URL and connection; no signature was saved."),
        Error::Approval(_) => tr(es, "No se pudo completar la firma. No se ha guardado ningún resultado.", "Signing failed. No result was saved."),
        Error::DestinationExists => tr(es, "El destino ya existe. No se ha reemplazado.", "The destination already exists. It was not replaced."),
        Error::Save => tr(es, "No se pudo guardar la firma. Comprueba el directorio de destino.", "Cannot save the signature. Check the destination directory."),
        Error::Cancelled => tr(es, "Operación cancelada.", "Operation cancelled."),
        Error::AuthorizationTimedOut => tr(es, "Se agotó el tiempo de autorización del certificado.", "Certificate authorization timed out."),
        Error::Response => tr(es, "El resultado supera el límite del protocolo. No se ha enviado.", "The result exceeds the protocol limit. It was not sent."),
        Error::Task => tr(es, "La operación se interrumpió. No se ha confirmado una firma guardada.", "The operation was interrupted. A saved signature has not been confirmed."),
    }.to_owned()
}

pub(super) fn restriction_text(restriction: Restriction, es: bool) -> &'static str {
    match restriction {
        Restriction::NotYetValid => tr(
            es,
            "el certificado aún no es válido",
            "certificate is not yet valid",
        ),
        Restriction::Expired => tr(es, "el certificado ha caducado", "certificate has expired"),
        Restriction::CertificateAuthority => tr(
            es,
            "no se permiten claves de autoridad certificadora",
            "CA keys are not permitted",
        ),
        Restriction::KeyUsage => tr(
            es,
            "el uso de clave no permite firmar documentos",
            "key usage prohibits document signing",
        ),
        Restriction::ExtendedKeyUsage => tr(
            es,
            "el uso extendido no permite firmar documentos",
            "extended key usage prohibits document signing",
        ),
        Restriction::UnhandledCriticalExtension => tr(
            es,
            "extensión crítica sin procesar",
            "unhandled critical extension",
        ),
        Restriction::PrivateKeyNotYetValid => tr(
            es,
            "el periodo de uso de la clave privada aún no ha comenzado",
            "private-key usage period has not begun",
        ),
        Restriction::PrivateKeyExpired => tr(
            es,
            "el periodo de uso de la clave privada ha terminado",
            "private-key usage period has ended",
        ),
        _ => tr(
            es,
            "restricción del certificado",
            "certificate signing restriction",
        ),
    }
}

pub(super) fn nss_runtime_unavailable(es: bool) -> &'static str {
    tr(
        es,
        "Se necesita una instalación compatible de NSS 3.98 o posterior.",
        "A compatible installation of NSS 3.98 or later is required.",
    )
}
