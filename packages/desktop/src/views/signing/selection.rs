use super::{
    messages::restriction_text,
    native::{source_label, source_value},
    review::{date, short_date},
    tr,
};
use crate::signing::{
    keystore::requested_format,
    native::{browser_allows_file, NativeSource},
};
use crate::signing_config::{DefaultKeystoreSource, KeystoreConfig};
use dioxus::prelude::*;
use firmica_protocol::signing::CertificateStore;
use firmica_providers::{Authentication, Availability, CertificateCandidate};
use firmica_validation::{CertificateAssessment, Restriction};
use ui::{
    algorithm_name, hex_lower as hex, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant,
    Collapsible,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CertificateSource {
    Pkcs12,
    Java,
    Pkcs8,
    RemoteCsc,
    ChooseNative,
    Native(NativeSource),
}

impl CertificateSource {
    /// Resolve the preferred initial certificate source for local signing from
    /// `[keystore].default_source`.
    pub(super) fn default_for_local(config: &KeystoreConfig) -> Self {
        match config.default_source {
            DefaultKeystoreSource::Auto => Self::Native(NativeSource::AllLocal),
            DefaultKeystoreSource::System => {
                #[cfg(windows)]
                {
                    Self::Native(NativeSource::CurrentUser)
                }
                #[cfg(target_os = "macos")]
                {
                    Self::Native(NativeSource::Keychain)
                }
                #[cfg(target_os = "linux")]
                {
                    Self::Native(NativeSource::SharedNss)
                }
            }
            DefaultKeystoreSource::Nss => Self::Native(NativeSource::Firefox),
            DefaultKeystoreSource::DniePcsc => Self::Native(NativeSource::DniePcsc),
            DefaultKeystoreSource::Pkcs11 => Self::Native(NativeSource::Pkcs11),
            DefaultKeystoreSource::Pkcs12 => Self::Pkcs12,
            DefaultKeystoreSource::RemoteCsc => Self::RemoteCsc,
        }
    }

    /// Smart initial certificate source for a browser request: respects
    /// `[keystore].use_default_for_browser` when compatible with the browser's
    /// requested store family, otherwise picks the store requested by AutoScript.
    pub(super) fn default_for_browser_with_config(
        store: CertificateStore,
        config: &KeystoreConfig,
    ) -> Self {
        if config.use_default_for_browser {
            let preferred = Self::default_for_local(config);
            if preferred.allowed_with_config(Some(store), config.allow_csc_for_browser) {
                return preferred;
            }
        }
        Self::default_for_browser(store)
    }

    /// Smart initial certificate source for a browser request: selects the
    /// requested store family (or the platform's primary native store on
    /// `CertificateStore::Default`) so citizens see their certificates right away.
    pub(super) fn default_for_browser(store: CertificateStore) -> Self {
        if requested_format(store).is_some() {
            Self::Java
        } else if store == CertificateStore::Pkcs12 {
            Self::Pkcs12
        } else if let Some(&native) = NativeSource::for_browser(store).first() {
            Self::Native(native)
        } else if browser_allows_file(store) {
            Self::Pkcs12
        } else {
            Self::ChooseNative
        }
    }

    pub(super) fn native(self) -> Option<NativeSource> {
        match self {
            Self::Native(source) => Some(source),
            _ => None,
        }
    }

    fn options_with_config(
        store: Option<CertificateStore>,
        allow_csc_for_browser: bool,
    ) -> impl Iterator<Item = Self> {
        let native = store.map_or(NativeSource::ALL, NativeSource::for_browser);
        [Self::Pkcs12, Self::Java, Self::Pkcs8, Self::RemoteCsc]
            .into_iter()
            .filter(move |source| source.allowed_with_config(store, allow_csc_for_browser))
            .chain(native.iter().copied().map(Self::Native))
    }

    #[cfg(test)]
    fn options(store: Option<CertificateStore>) -> impl Iterator<Item = Self> {
        Self::options_with_config(store, false)
    }

    pub(super) fn allowed(self, store: Option<CertificateStore>) -> bool {
        self.allowed_with_config(store, false)
    }

    pub(super) fn allowed_with_config(
        self,
        store: Option<CertificateStore>,
        allow_csc_for_browser: bool,
    ) -> bool {
        let Some(store) = store else {
            return self != Self::ChooseNative;
        };
        match self {
            Self::Pkcs12 => matches!(store, CertificateStore::Default | CertificateStore::Pkcs12),
            Self::Java => store == CertificateStore::Default || requested_format(store).is_some(),
            Self::RemoteCsc => allow_csc_for_browser && store == CertificateStore::Default,
            Self::Native(source) => NativeSource::for_browser(store).contains(&source),
            _ => false,
        }
    }

    fn value(self) -> &'static str {
        match self {
            Self::Pkcs12 | Self::ChooseNative => "file",
            Self::Java => "java",
            Self::Pkcs8 => "pkcs8",
            Self::RemoteCsc => "csc",
            Self::Native(source) => source_value(source),
        }
    }

    pub(super) fn label(self, spanish: bool) -> &'static str {
        match self {
            Self::Pkcs12 => tr(
                spanish,
                "Archivo (.p12 / .pfx)",
                "Certificate file (.p12 / .pfx)",
            ),
            Self::Java => tr(
                spanish,
                "Almacén Java (JKS / JCEKS)",
                "Java keystore (JKS / JCEKS)",
            ),
            Self::Pkcs8 => tr(spanish, "Clave PKCS#8 cifrada", "Encrypted PKCS#8 key"),
            Self::RemoteCsc => tr(
                spanish,
                "Firma remota (CSC API v2)",
                "Remote QES (CSC API v2)",
            ),
            Self::ChooseNative => tr(
                spanish,
                "Selecciona un origen local",
                "Select a local source",
            ),
            Self::Native(source) => source_label(source, spanish),
        }
    }

    pub(super) fn short_label(self, spanish: bool) -> &'static str {
        match self {
            Self::Pkcs12 => tr(spanish, "Archivo .p12", ".p12 file"),
            Self::Java => tr(spanish, "Almacén Java", "Java keystore"),
            Self::Pkcs8 => "PKCS#8",
            Self::RemoteCsc => tr(spanish, "QES remoto (CSC)", "Remote QES (CSC)"),
            Self::ChooseNative => tr(spanish, "Origen local", "Local source"),
            Self::Native(NativeSource::AllLocal) => tr(
                spanish,
                "Mi equipo y tarjetas (recomendado)",
                "My computer & smart cards (recommended)",
            ),
            Self::Native(NativeSource::DniePcsc) => tr(spanish, "DNIe directo", "Direct DNIe"),
            Self::Native(NativeSource::Pkcs11) => tr(spanish, "Tarjeta / PKCS#11", "Smart card"),
            Self::Native(NativeSource::Firefox) => "Firefox",
            Self::Native(source) => source_label(source, spanish),
        }
    }
}

pub(super) use firmica_core::signing::template_fields_from_assessment;

/// Short human-readable holder name for certificate cards and summaries.
pub(super) fn holder_display(assessment: Option<&CertificateAssessment>, fallback: &str) -> String {
    assessment
        .and_then(|a| {
            a.subject_name()
                .filter(|name| !name.is_empty())
                .or_else(|| (!a.subject().is_empty()).then_some(a.subject()))
        })
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| fallback.to_owned())
}

const EXPIRING_SOON_DAYS: u64 = 30;
const SECONDS_PER_DAY: u64 = 86_400;

/// Returns remaining whole days (`0..=30`) when a currently valid certificate expires soon.
pub(super) fn days_until_expiry(
    assessment: &CertificateAssessment,
    now: std::time::SystemTime,
) -> Option<u64> {
    if assessment.restrictions().contains(&Restriction::Expired)
        || assessment
            .restrictions()
            .contains(&Restriction::NotYetValid)
    {
        return None;
    }
    let remaining = assessment.not_after().duration_since(now).ok()?;
    let days = remaining.as_secs() / SECONDS_PER_DAY;
    (days <= EXPIRING_SOON_DAYS).then_some(days)
}

/// Short human-readable status badge for a certificate candidate.
pub(super) fn candidate_badge(
    candidate: &CertificateCandidate,
    assessment: Option<&CertificateAssessment>,
    eligible: bool,
    duplicate: bool,
    filtered_out: bool,
    spanish: bool,
) -> (&'static str, BadgeVariant) {
    if duplicate {
        return (tr(spanish, "Duplicado", "Duplicate"), BadgeVariant::Warning);
    }
    if eligible {
        if let Some(retries) = candidate.pin_retries_left() {
            match retries {
                0 => {
                    return (
                        tr(spanish, "PIN bloqueado", "PIN blocked"),
                        BadgeVariant::Destructive,
                    )
                }
                1 => {
                    return (
                        tr(spanish, "1 intento de PIN", "1 PIN attempt left"),
                        BadgeVariant::Destructive,
                    )
                }
                2 => {
                    return (
                        tr(spanish, "2 intentos de PIN", "2 PIN attempts left"),
                        BadgeVariant::Warning,
                    )
                }
                _ => {}
            }
        }
        let expiring = assessment
            .and_then(|a| days_until_expiry(a, std::time::SystemTime::now()))
            .is_some();
        return match candidate.authentication() {
            Authentication::Pin => (
                tr(spanish, "Requiere PIN", "PIN required"),
                if expiring {
                    BadgeVariant::Warning
                } else {
                    BadgeVariant::Secondary
                },
            ),
            Authentication::PinAndCan => (
                tr(spanish, "PIN + NFC CAN", "PIN + NFC CAN"),
                if expiring {
                    BadgeVariant::Warning
                } else {
                    BadgeVariant::Secondary
                },
            ),
            Authentication::Password => (
                tr(spanish, "Con contraseña", "Password required"),
                if expiring {
                    BadgeVariant::Warning
                } else {
                    BadgeVariant::Secondary
                },
            ),
            _ if expiring => (
                tr(spanish, "Caduca pronto", "Expires soon"),
                BadgeVariant::Warning,
            ),
            _ => (tr(spanish, "Disponible", "Ready"), BadgeVariant::Success),
        };
    }
    if filtered_out {
        return (tr(spanish, "Filtrado", "Filtered"), BadgeVariant::Outline);
    }
    if candidate.availability() == Availability::PublicOnly {
        return (
            tr(spanish, "Sin clave privada", "No private key"),
            BadgeVariant::Outline,
        );
    }
    if let Some(assessment) = assessment {
        if assessment.restrictions().contains(&Restriction::Expired) {
            return (
                tr(spanish, "Caducado", "Expired"),
                BadgeVariant::Destructive,
            );
        }
        if assessment
            .restrictions()
            .contains(&Restriction::NotYetValid)
        {
            return (
                tr(spanish, "Aún no válido", "Not yet valid"),
                BadgeVariant::Warning,
            );
        }
        if !assessment.restrictions().is_empty() {
            return (
                tr(spanish, "No apto para firmar", "Cannot sign"),
                BadgeVariant::Warning,
            );
        }
    }
    (
        tr(spanish, "No disponible", "Unavailable"),
        BadgeVariant::Outline,
    )
}

/// Concise validity string for certificate cards (e.g. `Válido hasta 04/12/2028`).
pub(super) fn validity_summary(
    assessment: Option<&CertificateAssessment>,
    spanish: bool,
) -> Option<String> {
    let assessment = assessment?;
    let until = short_date(assessment.not_after(), spanish);
    if assessment.restrictions().contains(&Restriction::Expired) {
        Some(format!("{} {until}", tr(spanish, "Caducó el", "Expired")))
    } else if let Some(days) = days_until_expiry(assessment, std::time::SystemTime::now()) {
        let suffix = match days {
            0 => tr(spanish, "caduca hoy", "expires today").to_owned(),
            1 => tr(spanish, "caduca mañana", "expires tomorrow").to_owned(),
            n if spanish => format!("caduca en {n} días"),
            n => format!("expires in {n} days"),
        };
        Some(format!(
            "{} {until} ({suffix})",
            tr(spanish, "Válido hasta", "Valid until")
        ))
    } else {
        Some(format!(
            "{} {until}",
            tr(spanish, "Válido hasta", "Valid until")
        ))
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
    let allow_csc_for_browser = use_hook(|| {
        crate::signing_config::load()
            .map(|c| c.keystore.allow_csc_for_browser)
            .unwrap_or(false)
    });
    let specific_stores: Vec<CertificateSource> = NativeSource::ALL
        .iter()
        .copied()
        .filter(|s| *s != NativeSource::AllLocal)
        .map(CertificateSource::Native)
        .collect();
    let other_formats = [CertificateSource::Java, CertificateSource::Pkcs8];
    let is_specific_or_other = specific_stores.contains(&source) || other_formats.contains(&source);
    let mut show_more_sources = use_signal(|| is_specific_or_other);

    if store.is_some() {
        return rsx! {
            label { class: "field-label", {tr(spanish, "Origen del certificado", "Certificate source")}
                select { id: "sign-certificate-source", class: "dx-input", disabled: busy || source_locked,
                    onchange: move |event| {
                        if busy || source_locked {
                            return;
                        }
                        let value = event.value();
                        if let Some(choice) = CertificateSource::options_with_config(store, allow_csc_for_browser)
                            .find(|source| source.value() == value)
                        {
                            on_select.call(choice);
                        }
                    },
                    if source == CertificateSource::ChooseNative {
                        option { value: source.value(), selected: true, disabled: true, {source.label(spanish)} }
                    }
                    for option in CertificateSource::options_with_config(store, allow_csc_for_browser) {
                        option { value: option.value(), selected: source == option, {option.label(spanish)} }
                    }
                }
            }
        };
    }

    let primary = [
        CertificateSource::Native(NativeSource::AllLocal),
        CertificateSource::Pkcs12,
        CertificateSource::RemoteCsc,
    ];

    rsx! {
        div { class: "source-selector",
            div { class: "chip-row", role: "group", aria_label: tr(spanish, "Origen del certificado", "Certificate source"),
                for option in primary {
                    Button {
                        key: "{option.value()}",
                        variant: if source == option { ButtonVariant::Primary } else { ButtonVariant::Outline },
                        size: ButtonSize::Small,
                        disabled: busy || source_locked,
                        onclick: move |_| {
                            if !busy && !source_locked {
                                on_select.call(option);
                            }
                        },
                        {option.short_label(spanish)}
                    }
                }
                Button {
                    variant: if show_more_sources() || is_specific_or_other { ButtonVariant::Secondary } else { ButtonVariant::Ghost },
                    size: ButtonSize::Small,
                    disabled: busy || source_locked,
                    onclick: move |_| show_more_sources.toggle(),
                    {tr(spanish, "Filtrar por almacén u otros", "Filter by store / other")}
                }
            }
            if show_more_sources() || is_specific_or_other {
                div { class: "chip-row",
                    for option in specific_stores {
                        Button {
                            key: "{option.value()}",
                            variant: if source == option { ButtonVariant::Primary } else { ButtonVariant::Outline },
                            size: ButtonSize::Small,
                            disabled: busy || source_locked,
                            onclick: move |_| {
                                if !busy && !source_locked {
                                    on_select.call(option);
                                }
                            },
                            {option.short_label(spanish)}
                        }
                    }
                    for option in other_formats {
                        Button {
                            key: "{option.value()}",
                            variant: if source == option { ButtonVariant::Primary } else { ButtonVariant::Outline },
                            size: ButtonSize::Small,
                            disabled: busy || source_locked,
                            onclick: move |_| {
                                if !busy && !source_locked {
                                    on_select.call(option);
                                }
                            },
                            {option.label(spanish)}
                        }
                    }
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
        Authentication::None => tr(spanish, "Ninguna", "None"),
        Authentication::Password => tr(spanish, "Contraseña", "Password"),
        Authentication::Pin => tr(spanish, "PIN o lector", "PIN or reader"),
        Authentication::PinAndCan => tr(spanish, "PIN + CAN (NFC PACE)", "PIN + CAN (NFC PACE)"),
        Authentication::ProviderManaged => tr(spanish, "Autorización del sistema", "System prompt"),
    };
    let availability = match candidate.availability() {
        Availability::Available => tr(spanish, "Disponible", "Available"),
        Availability::Locked => tr(
            spanish,
            "Bloqueada hasta autenticar",
            "Unlocked on authentication",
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
        None => tr(spanish, "No evaluable", "Could not assess").to_owned(),
        Some(assessment) if assessment.restrictions().is_empty() => {
            tr(spanish, "Ninguna", "None").to_owned()
        }
        Some(assessment) => assessment
            .restrictions()
            .iter()
            .map(|restriction| restriction_text(*restriction, spanish))
            .collect::<Vec<_>>()
            .join(" · "),
    };
    rsx! {
        Collapsible { title: tr(spanish, "Detalles del certificado", "Certificate details").to_owned(),
            dl { class: "details",
                if let Some(assessment) = assessment {
                    dt { {tr(spanish, "Titular (DN)", "Subject (DN)")} }
                    dd { "{assessment.subject()}" }
                    dt { {tr(spanish, "Emisor", "Issuer")} }
                    dd { "{assessment.issuer()}" }
                    dt { {tr(spanish, "Número de serie", "Serial number")} }
                    dd { class: "technical-value", {hex(assessment.serial())} }
                    dt { {tr(spanish, "Validez", "Validity")} }
                    dd { "{date(assessment.not_before())} – {date(assessment.not_after())}" }
                }
                dt { {tr(spanish, "Huella SHA-256", "SHA-256 fingerprint")} }
                dd { class: "technical-value", {hex(candidate.fingerprint())} }
                dt { {tr(spanish, "Origen", "Source")} }
                dd { "{source}" if let Some(location) = location.filter(|location| !location.is_empty()) { " · {location}" } }
                dt { {tr(spanish, "Algoritmo", "Algorithm")} }
                dd {
                    if !algorithms.is_empty() {
                        "{algorithms}"
                    } else if candidate.availability() == Availability::Locked {
                        {tr(spanish, "Pendiente de PIN", "Pending PIN")}
                    } else {
                        {tr(spanish, "No disponible", "Unavailable")}
                    }
                }
                dt { {tr(spanish, "Acceso", "Access")} }
                dd { "{authentication} · {availability}" }
                if let Some(retries) = candidate.pin_retries_left() {
                    dt { {tr(spanish, "Intentos de PIN restantes", "Remaining PIN attempts")} }
                    dd { "{retries}" }
                }
                dt { {tr(spanish, "Restricciones", "Restrictions")} }
                dd { "{restrictions}" }
            }
        }
    }
}

/// Render a selectable certificate card row shared by native stores and keystores.
#[component]
pub(super) fn CertificateCard(
    holder: String,
    issuer: Option<String>,
    validity: Option<String>,
    extra: Option<String>,
    badge_text: &'static str,
    badge_variant: BadgeVariant,
    selected: bool,
    selectable: bool,
    disabled: bool,
    onclick: EventHandler<MouseEvent>,
) -> Element {
    rsx! {
        button {
            r#type: "button",
            class: "cert-card",
            "data-selected": if selected { "true" } else { "false" },
            "data-selectable": if selectable { "true" } else { "false" },
            aria_pressed: if selected { "true" } else { "false" },
            disabled: disabled || !selectable,
            onclick: move |event| onclick.call(event),
            div { class: "cert-card-main",
                span { class: "cert-card-title", "{holder}" }
                div { class: "cert-card-meta",
                    if let Some(issuer) = issuer.filter(|s| !s.is_empty()) {
                        span { "{issuer}" }
                    }
                    if let Some(validity) = validity {
                        span { "{validity}" }
                    }
                    if let Some(extra) = extra.filter(|s| !s.is_empty()) {
                        span { class: "cert-card-extra", "{extra}" }
                    }
                }
            }
            Badge { variant: badge_variant, "{badge_text}" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_source_options_respect_the_requested_store() {
        use CertificateSource::{Java, Pkcs12, Pkcs8};
        use CertificateStore::{Default, Jceks, Pkcs11, Pkcs12 as Pkcs12Store};
        for store in [Default, Jceks, Pkcs12Store, Pkcs11] {
            assert!(!Pkcs8.allowed(Some(store)));
        }
        assert!(Pkcs8.allowed(None));
        assert_eq!(CertificateSource::options(Some(Jceks)).count(), 1);
        assert!(CertificateSource::options(Some(Jceks)).eq([Java]));
        assert!(CertificateSource::options(Some(Pkcs12Store)).eq([Pkcs12]));
        assert!(CertificateSource::options(Some(Pkcs11))
            .eq([CertificateSource::Native(NativeSource::Pkcs11)]));
        assert_eq!(
            CertificateSource::default_for_browser(Default),
            CertificateSource::Native(NativeSource::ALL[0])
        );
        assert_eq!(CertificateSource::default_for_browser(Jceks), Java);
        assert_eq!(CertificateSource::default_for_browser(Pkcs12Store), Pkcs12);
        assert_eq!(
            CertificateSource::default_for_browser(Pkcs11),
            CertificateSource::Native(NativeSource::Pkcs11)
        );
        assert_eq!(
            CertificateSource::default_for_browser(CertificateStore::Mozilla),
            CertificateSource::Native(NativeSource::MozillaWithOs)
        );
    }

    #[test]
    fn default_source_respects_keystore_config_and_browser_compatibility() {
        let mut ks = KeystoreConfig::default();
        assert_eq!(
            CertificateSource::default_for_local(&ks),
            CertificateSource::Native(NativeSource::AllLocal)
        );

        ks.default_source = DefaultKeystoreSource::Pkcs12;
        assert_eq!(
            CertificateSource::default_for_local(&ks),
            CertificateSource::Pkcs12
        );
        // When use_default_for_browser is false, browser keeps its own default.
        assert_eq!(
            CertificateSource::default_for_browser_with_config(CertificateStore::Default, &ks),
            CertificateSource::Native(NativeSource::ALL[0])
        );
        // When use_default_for_browser is true and compatible with Default, honors Pkcs12.
        ks.use_default_for_browser = true;
        assert_eq!(
            CertificateSource::default_for_browser_with_config(CertificateStore::Default, &ks),
            CertificateSource::Pkcs12
        );
        // When browser explicitly demands Pkcs11, incompatible Pkcs12 preference falls back safely.
        assert_eq!(
            CertificateSource::default_for_browser_with_config(CertificateStore::Pkcs11, &ks),
            CertificateSource::Native(NativeSource::Pkcs11)
        );
    }
}
