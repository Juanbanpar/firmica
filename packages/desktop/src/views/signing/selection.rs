use super::{
    messages::restriction_text,
    native::{source_label, source_value},
    review::date,
    tr, FIELD,
};
use crate::signing::{keystore::requested_format, native::NativeSource};
use dioxus::prelude::*;
use firmica_protocol::signing::CertificateStore;
use firmica_providers::{Authentication, Availability, CertificateCandidate};
use firmica_validation::CertificateAssessment;
use ui::{algorithm_name, hex_lower as hex};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CertificateSource {
    Pkcs12,
    Java,
    Pkcs8,
    Public,
    ChooseNative,
    Native(NativeSource),
}

impl CertificateSource {
    pub(super) fn native(self) -> Option<NativeSource> {
        match self {
            Self::Native(source) => Some(source),
            _ => None,
        }
    }

    fn options(store: Option<CertificateStore>) -> impl Iterator<Item = Self> {
        let native = store.map_or(NativeSource::ALL, NativeSource::for_browser);
        [Self::Pkcs12, Self::Java, Self::Pkcs8, Self::Public]
            .into_iter()
            .filter(move |source| source.allowed(store))
            .chain(native.iter().copied().map(Self::Native))
    }

    pub(super) fn allowed(self, store: Option<CertificateStore>) -> bool {
        let Some(store) = store else {
            return self != Self::ChooseNative;
        };
        match self {
            Self::Pkcs12 => matches!(store, CertificateStore::Default | CertificateStore::Pkcs12),
            Self::Java => store == CertificateStore::Default || requested_format(store).is_some(),
            Self::Native(source) => NativeSource::for_browser(store).contains(&source),
            _ => false,
        }
    }

    fn value(self) -> &'static str {
        match self {
            Self::Pkcs12 | Self::ChooseNative => "file",
            Self::Java => "java",
            Self::Pkcs8 => "pkcs8",
            Self::Public => "public",
            Self::Native(source) => source_value(source),
        }
    }

    fn label(self, spanish: bool) -> &'static str {
        match self {
            Self::Pkcs12 => "PKCS#12 / PFX",
            Self::Java => tr(spanish, "Almacén Java", "Java keystore"),
            Self::Pkcs8 => tr(spanish, "PKCS#8 cifrado", "Encrypted PKCS#8"),
            Self::Public => tr(spanish, "Certificados públicos", "Public certificates"),
            Self::ChooseNative => tr(
                spanish,
                "Selecciona un origen local",
                "Select a local source",
            ),
            Self::Native(source) => source_label(source, spanish),
        }
    }
}

#[component]
pub(super) fn SourcePicker(
    source: CertificateSource,
    busy: bool,
    source_locked: bool,
    store: Option<CertificateStore>,
    spanish: bool,
    on_select: EventHandler<CertificateSource>,
) -> Element {
    rsx! {
        label { class: "block", {tr(spanish, "Origen del certificado", "Certificate source")}
            select { id: "sign-certificate-source", class: FIELD, value: source.value(), disabled: busy || source_locked,
                onchange: move |event| {
                    if busy || source_locked {
                        return;
                    }
                    let value = event.value();
                    if let Some(choice) = CertificateSource::options(store).find(|source| source.value() == value) {
                        on_select.call(choice);
                    }
                },
                if source == CertificateSource::ChooseNative {
                    option { value: source.value(), disabled: true, {source.label(spanish)} }
                }
                for option in CertificateSource::options(store) {
                    option { value: option.value(), {option.label(spanish)} }
                }
            }
        }
    }
}

pub(super) fn certificate_details(
    candidate: &CertificateCandidate,
    assessment: Option<&CertificateAssessment>,
    source: &str,
    location: Option<&str>,
    spanish: bool,
) -> Element {
    let authentication = match candidate.authentication() {
        Authentication::None => tr(spanish, "Ninguna indicada", "None indicated"),
        Authentication::Password => tr(spanish, "Contraseña", "Password"),
        Authentication::Pin => tr(spanish, "PIN o lector protegido", "PIN or protected reader"),
        Authentication::ProviderManaged => {
            tr(spanish, "Autorización del sistema", "System authorization")
        }
    };
    let availability = match candidate.availability() {
        Availability::Available => tr(spanish, "Disponible", "Available"),
        Availability::Locked => tr(
            spanish,
            "Por confirmar tras la autenticación",
            "Confirmed after authentication",
        ),
        Availability::PublicOnly => tr(
            spanish,
            "Solo certificado público",
            "Public certificate only",
        ),
        Availability::Unavailable => tr(spanish, "No disponible", "Unavailable"),
    };
    let algorithms = candidate
        .capabilities()
        .iter()
        .map(|capability| algorithm_name(capability.algorithm))
        .collect::<Vec<_>>()
        .join(", ");
    let restrictions = match assessment {
        None => tr(
            spanish,
            "No se pudo evaluar el certificado",
            "Certificate could not be assessed",
        )
        .to_owned(),
        Some(assessment) if assessment.restrictions().is_empty() => {
            tr(spanish, "Ninguna detectada", "None found").to_owned()
        }
        Some(assessment) => assessment
            .restrictions()
            .iter()
            .map(|restriction| restriction_text(*restriction, spanish))
            .collect::<Vec<_>>()
            .join(" · "),
    };
    rsx! {
        dl { class: "grid grid-cols-1 gap-2 break-words sm:grid-cols-[11rem_1fr]",
            if let Some(assessment) = assessment {
                dt { {tr(spanish, "Titular", "Subject")} }
                dd { "{assessment.subject()}" }
                dt { {tr(spanish, "Emisor declarado", "Claimed issuer")} }
                dd { "{assessment.issuer()}" }
                dt { {tr(spanish, "Número de serie", "Serial number")} }
                dd { class: "break-all font-mono text-xs", {hex(assessment.serial())} }
                dt { {tr(spanish, "Validez", "Validity")} }
                dd { "{date(assessment.not_before())} – {date(assessment.not_after())}" }
            }
            dt { {tr(spanish, "Huella SHA-256", "SHA-256 fingerprint")} }
            dd { class: "break-all font-mono text-xs", {hex(candidate.fingerprint())} }
            dt { {tr(spanish, "Origen", "Source")} }
            dd { "{source}" if let Some(location) = location.filter(|location| !location.is_empty()) { " · {location}" } }
            dt { {tr(spanish, "Algoritmos de firma", "Signing algorithms")} }
            dd {
                if !algorithms.is_empty() {
                    "{algorithms}"
                } else if candidate.availability() == Availability::Locked {
                    {tr(spanish, "Sin confirmar", "Unconfirmed")}
                } else {
                    {tr(spanish, "Ninguno disponible", "None available")}
                }
            }
            dt { {tr(spanish, "Autenticación", "Authentication")} }
            dd { "{authentication}" }
            dt { {tr(spanish, "Clave privada", "Private key")} }
            dd { "{availability}" }
            dt { {tr(spanish, "Restricciones locales", "Local restrictions")} }
            dd { "{restrictions}" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_source_options_respect_the_requested_store() {
        use CertificateSource::{Java, Pkcs12, Pkcs8, Public};
        use CertificateStore::{Default, Jceks, Pkcs11, Pkcs12 as Pkcs12Store};
        for store in [Default, Jceks, Pkcs12Store, Pkcs11] {
            assert!(!Pkcs8.allowed(Some(store)));
            assert!(!Public.allowed(Some(store)));
        }
        assert!(Public.allowed(None));
        assert!(Pkcs8.allowed(None));
        assert_eq!(CertificateSource::options(Some(Jceks)).count(), 1);
        assert!(CertificateSource::options(Some(Jceks)).eq([Java]));
        assert!(CertificateSource::options(Some(Pkcs12Store)).eq([Pkcs12]));
        assert!(CertificateSource::options(Some(Pkcs11))
            .eq([CertificateSource::Native(NativeSource::Pkcs11)]));
    }
}
