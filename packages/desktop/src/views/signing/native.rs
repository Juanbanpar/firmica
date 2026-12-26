use super::{
    selection::{
        candidate_badge, certificate_details, holder_display, template_fields_from_assessment,
        validity_summary, CertificateCard,
    },
    tr,
};
use crate::signing::{
    native::{browser_allows_file, discover_if_active_with_can, NativeSource, ProviderLocation},
    Error,
};
use dioxus::prelude::*;
use firmica_core::{signing::matches_certificate_filters, ReviewOutcome};
use firmica_protocol::signing::{CertificateFilters, CertificateStore};
use firmica_providers::{
    pcsc_dnie::{PcscDnieProvider, PcscPacePrompt},
    pkcs11::Pkcs11Provider,
    Authentication, Availability, CertificateCandidate, Error as ProviderError, WorkerError,
};
use firmica_signing::{format::TemplateFields, SignatureAlgorithm};
use firmica_validation::{assess_document_signing, CertificateAssessment};
use secrecy::SecretString;
use std::{collections::HashMap, time::SystemTime};
use ui::{
    hex_lower as hex, Alert, AlertVariant, AppIcon, Button, ButtonSize, ButtonVariant, Icon, Input,
};

#[derive(Default)]
pub(super) struct Picker {
    source: Option<NativeSource>,
    selection_only: bool,
    generation: u64,
    entries: Vec<Entry>,
    selected: Option<usize>,
    load_error: Option<Error>,
    unavailable: Vec<NativeSource>,
    pace_prompts: Vec<PcscPacePrompt>,
    pace_can: Option<SecretString>,
    loaded: bool,
}

struct Entry {
    candidate: CertificateCandidate,
    assessment: Option<CertificateAssessment>,
    duplicate: bool,
    filtered_out: bool,
    location: Option<ProviderLocation>,
}

impl Entry {
    fn selectable(&self, selection_only: bool) -> bool {
        if selection_only {
            return !self.duplicate && !self.filtered_out && self.assessment.is_some();
        }
        !self.duplicate
            && !self.filtered_out
            && matches!(
                self.candidate.availability(),
                Availability::Available | Availability::Locked
            )
            && self
                .assessment
                .as_ref()
                .is_some_and(CertificateAssessment::permits_local_signing)
            && (matches!(
                self.candidate.authentication(),
                Authentication::Pin | Authentication::PinAndCan
            ) || !self.candidate.capabilities().is_empty())
    }

    #[cfg(test)]
    fn algorithm(&self) -> Option<SignatureAlgorithm> {
        self.candidate
            .capabilities()
            .first()
            .map(|capability| capability.algorithm)
    }

    fn source(&self, fallback: NativeSource) -> NativeSource {
        self.location
            .as_ref()
            .map_or(fallback, |location| location.source)
    }

    fn location_label(&self) -> Option<&str> {
        self.location
            .as_ref()
            .and_then(|location| location.label.as_deref())
    }
}

impl Picker {
    pub(super) fn for_source(source: Option<NativeSource>) -> Self {
        Self {
            source,
            ..Self::default()
        }
    }

    pub(super) fn for_selection(source: Option<NativeSource>) -> Self {
        Self {
            source,
            selection_only: true,
            ..Self::default()
        }
    }

    pub(super) fn source(&self) -> Option<NativeSource> {
        self.source
    }

    pub(super) fn loaded(&self) -> bool {
        self.loaded
    }

    pub(super) fn selected(&self) -> Option<(NativeSource, CertificateCandidate)> {
        let source = self.source?;
        let entry = self.entries.get(self.selected?)?;
        entry
            .selectable(self.selection_only)
            .then(|| (source, entry.candidate.clone()))
    }

    pub(super) fn selected_public_certificate(
        &self,
        spanish: bool,
    ) -> Option<(Vec<u8>, &'static str, Option<String>)> {
        let fallback = self.source?;
        let entry = self.entries.get(self.selected?)?;
        if !entry.selectable(self.selection_only) {
            return None;
        }
        let source = source_label(entry.source(fallback), spanish);
        let token = PcscDnieProvider::selection_label(&entry.candidate)
            .or_else(|| Pkcs11Provider::selection_label(&entry.candidate));
        let location = [entry.location_label(), token.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
        Some((
            entry.candidate.identity().certificate_der.clone(),
            source,
            (!location.is_empty()).then_some(location),
        ))
    }

    pub(super) fn selected_template_fields(&self) -> Option<TemplateFields> {
        let entry = self.entries.get(self.selected?)?;
        entry
            .selectable(self.selection_only)
            .then(|| {
                entry
                    .assessment
                    .as_ref()
                    .map(template_fields_from_assessment)
            })
            .flatten()
    }

    pub(super) fn selected_holder(&self, spanish: bool) -> Option<String> {
        let entry = self.entries.get(self.selected?)?;
        entry.selectable(self.selection_only).then(|| {
            holder_display(
                entry.assessment.as_ref(),
                tr(spanish, "Certificado seleccionado", "Selected certificate"),
            )
        })
    }

    pub(super) fn has_selection(&self) -> bool {
        self.selected
            .and_then(|index| self.entries.get(index))
            .is_some_and(|entry| entry.selectable(self.selection_only))
    }

    pub(super) fn authentication(&self) -> Option<Authentication> {
        Some(
            self.entries
                .get(self.selected?)
                .filter(|entry| entry.selectable(self.selection_only))?
                .candidate
                .authentication(),
        )
    }

    pub(super) fn selected_pin_retries(&self) -> Option<u8> {
        self.entries
            .get(self.selected?)
            .filter(|entry| entry.selectable(self.selection_only))?
            .candidate
            .pin_retries_left()
    }

    pub(super) fn selected_is_pcsc_dnie(&self) -> bool {
        self.selected
            .and_then(|index| self.entries.get(index))
            .filter(|entry| entry.selectable(self.selection_only))
            .is_some_and(|entry| {
                entry.candidate.reference().provider().as_str()
                    == firmica_providers::pcsc_dnie::PROVIDER_ID
            })
    }

    pub(super) fn pace_can(&self) -> Option<SecretString> {
        self.pace_can.clone()
    }

    pub(super) fn set_pace_can(&mut self, can: Option<SecretString>) {
        self.pace_can = can;
    }

    #[cfg(test)]
    pub(super) fn algorithm(&self) -> Option<SignatureAlgorithm> {
        self.entries
            .get(self.selected?)
            .filter(|entry| entry.selectable(self.selection_only))?
            .algorithm()
    }

    pub(super) fn clear_selection(&mut self) {
        self.selected = None;
    }

    fn select_index(&mut self, generation: u64, index: usize) {
        if self.generation == generation && self.entries.get(index).is_some() {
            self.selected = Some(index);
        }
    }
}

pub(super) fn source_label(source: NativeSource, spanish: bool) -> &'static str {
    match source {
        NativeSource::AllLocal => tr(spanish, "Todos los almacenes", "All stores"),
        #[cfg(windows)]
        NativeSource::CurrentUser => tr(spanish, "Windows (usuario)", "Windows (Current User)"),
        #[cfg(windows)]
        NativeSource::LocalMachine => tr(spanish, "Windows (equipo)", "Windows (Local Machine)"),
        #[cfg(windows)]
        NativeSource::WindowsPersonal => tr(spanish, "Almacén de Windows", "Windows stores"),
        #[cfg(target_os = "macos")]
        NativeSource::Keychain => tr(spanish, "Llavero de macOS", "macOS Keychain"),
        #[cfg(target_os = "linux")]
        NativeSource::SharedNss => tr(spanish, "Sistema (NSS)", "System (NSS)"),
        NativeSource::Firefox => tr(spanish, "Perfil de Firefox", "Firefox profile"),
        NativeSource::MozillaWithOs => tr(spanish, "Almacenes Mozilla", "Mozilla stores"),
        NativeSource::DniePcsc => tr(spanish, "DNIe directo (PC/SC)", "Direct DNIe (PC/SC)"),
        NativeSource::Pkcs11 => tr(spanish, "Tarjeta / PKCS#11", "Smart card / PKCS#11"),
    }
}

pub(super) fn source_value(source: NativeSource) -> &'static str {
    match source {
        NativeSource::AllLocal => "all",
        #[cfg(windows)]
        NativeSource::CurrentUser => "user",
        #[cfg(windows)]
        NativeSource::LocalMachine => "machine",
        #[cfg(windows)]
        NativeSource::WindowsPersonal => "windows",
        #[cfg(target_os = "macos")]
        NativeSource::Keychain => "keychain",
        #[cfg(target_os = "linux")]
        NativeSource::SharedNss => "shared-nss",
        NativeSource::Firefox => "firefox",
        NativeSource::MozillaWithOs => "mozilla-with-os",
        NativeSource::DniePcsc => "dnie-pcsc",
        NativeSource::Pkcs11 => "pkcs11",
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct BrowserStore {
    pub store: CertificateStore,
    pub algorithm: Option<SignatureAlgorithm>,
    pub filters: CertificateFilters,
    pub sticky_fingerprint: Option<[u8; 32]>,
}

#[component]
pub(super) fn CertificatePicker(
    mut picker: Signal<Picker>,
    busy: Signal<bool>,
    spanish: bool,
    browser_store: Option<BrowserStore>,
    on_report_store_error: EventHandler<ReviewOutcome>,
    on_selection_change: EventHandler<()>,
    on_refresh: EventHandler<MouseEvent>,
) -> Element {
    let initial_show_expired = use_hook(|| {
        crate::signing_config::load()
            .map(|cfg| cfg.keystore.show_expired)
            .unwrap_or(false)
    });
    let mut show_unavailable = use_signal(move || initial_show_expired);
    let mut detected_drivers = use_signal(Vec::<crate::module_config::DetectedModule>::new);
    let mut authorizing_driver = use_signal(|| false);
    let mut can_input = use_signal(String::new);
    use_effect(move || {
        let state = picker.read();
        let needs_pkcs11_driver =
            state.source == Some(NativeSource::Pkcs11) && state.loaded && state.entries.is_empty();
        drop(state);
        if needs_pkcs11_driver {
            spawn(async move {
                let found =
                    tokio::task::spawn_blocking(crate::module_config::detect_system_modules)
                        .await
                        .unwrap_or_default();
                detected_drivers.set(found);
            });
        } else if !detected_drivers.peek().is_empty() {
            detected_drivers.write().clear();
        }
    });
    let state = picker.read();
    let source = state.source;
    let generation = state.generation;
    let selection_only = state.selection_only;
    let store_unavailable = state.load_error.is_some()
        || (!state.unavailable.is_empty()
            && state
                .entries
                .iter()
                .all(|entry| !entry.selectable(selection_only)));
    let selectable_count = state
        .entries
        .iter()
        .filter(|e| e.selectable(selection_only))
        .count();
    let unavailable_count = state.entries.len().saturating_sub(selectable_count);
    let has_pace_prompts = !state.pace_prompts.is_empty();
    let can_incorrect = matches!(
        &state.load_error,
        Some(Error::Provider(ProviderError::Worker(
            WorkerError::TokenCanIncorrect
        )))
    );
    let no_certificates = state.loaded && selectable_count == 0 && !has_pace_prompts;

    // Detect duplicate display names among selectable certs so we add a short fingerprint suffix only when needed.
    let mut name_counts: HashMap<String, usize> = HashMap::new();
    for entry in state
        .entries
        .iter()
        .filter(|e| e.selectable(selection_only))
    {
        let name = holder_display(
            entry.assessment.as_ref(),
            tr(spanish, "Certificado", "Certificate"),
        );
        *name_counts.entry(name).or_insert(0) += 1;
    }

    rsx! {
        if let Some(source) = source {
            div { class: "cert-picker-toolbar",
                div { class: "actions",
                    Button {
                        id: "sign-native-refresh",
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        disabled: busy(),
                        onclick: move |event| { if !busy() { on_refresh.call(event); } },
                        AppIcon { icon: Icon::Refresh }
                        if state.loaded {
                            {tr(spanish, "Actualizar", "Refresh")}
                        } else {
                            {tr(spanish, "Cargar certificados", "Load certificates")}
                        }
                    }
                    if source == NativeSource::Pkcs11 {
                        Link { class: "inline-setup-link", to: crate::Route::Pkcs11Setup {},
                            {tr(spanish, "Configurar módulos", "Configure modules")}
                        }
                    }
                    if matches!(source, NativeSource::Firefox | NativeSource::MozillaWithOs) {
                        Link { class: "inline-setup-link", to: crate::Route::NssSetup {},
                            {tr(spanish, "Cambiar perfil de Firefox", "Change Firefox profile")}
                        }
                    }
                }
            }

            if !state.unavailable.is_empty()
                && (source != NativeSource::AllLocal || selectable_count == 0)
            {
                Alert { variant: AlertVariant::Warning,
                    {tr(spanish, "Almacenes no disponibles:", "Unavailable stores:")} " "
                    {state.unavailable.iter().map(|source| source_label(*source, spanish)).collect::<Vec<_>>().join(", ")}
                }
            }

            if busy() && state.entries.is_empty() {
                Alert { variant: AlertVariant::Info,
                    {tr(spanish, "Buscando certificados…", "Looking for certificates…")}
                }
            } else if let Some(error) = &state.load_error {
                Alert { variant: AlertVariant::Destructive,
                    if matches!(error, Error::Provider(ProviderError::AuthenticationRequired)) {
                        {tr(spanish, "Desbloquea el almacén de certificados y pulsa Actualizar.", "Unlock the certificate store and press Refresh.")}
                    } else if matches!(error, Error::Provider(ProviderError::Worker(WorkerError::TokenCanIncorrect))) {
                        {tr(spanish, "Código CAN incorrecto. Comprueba los 6 dígitos impresos en la esquina inferior derecha del DNIe e inténtalo de nuevo.", "Incorrect CAN. Check the 6 digits printed on the bottom-right corner of the DNIe and try again.")}
                    } else if matches!(error, Error::Provider(ProviderError::Worker(WorkerError::NssRuntime))) {
                        {super::messages::nss_runtime_unavailable(spanish)}
                    } else {
                        {tr(spanish, "No se pudo leer este almacén de certificados.", "Could not read this certificate store.")}
                    }
                }
            } else if no_certificates {
                Alert { variant: AlertVariant::Info,
                    div { class: "stack",
                        span {
                            {tr(spanish,
                                "No hay certificados aptos para firmar aquí. Prueba con otro origen o selecciona un archivo .p12.",
                                "No signing certificates found here. Try another source or choose a .p12 file.")}
                        }
                        if crate::cert_import::is_supported() {
                            Link { class: "inline-setup-link", to: crate::Route::PublicCertificates {},
                                {tr(spanish, "Importar .p12 / .pfx al almacén del sistema", "Import .p12 / .pfx into system store")}
                            }
                        }
                    }
                }
            }
            if has_pace_prompts || can_incorrect {
                {
                    let reader_names = state
                        .pace_prompts
                        .iter()
                        .map(|p| p.reader_name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    let can_valid = can_input().trim().len() == 6
                        && can_input().trim().bytes().all(|b| b.is_ascii_digit());
                    rsx! {
                        Alert { variant: AlertVariant::Info,
                            div { class: "stack",
                                p {
                                    if reader_names.is_empty() {
                                        {tr(
                                            spanish,
                                            "DNIe sin contacto (NFC) detectado. Introduce el código CAN de 6 dígitos (esquina inferior derecha del DNIe) para abrir el canal PACE y leer los certificados.",
                                            "Contactless DNIe (NFC) detected. Enter the 6-digit CAN (bottom-right corner of the DNIe) to establish PACE and read certificates.",
                                        )}
                                    } else {
                                        {if spanish {
                                            format!("DNIe sin contacto (NFC) detectado en {reader_names}. Introduce el código CAN de 6 dígitos (esquina inferior derecha del DNIe) para leer los certificados.")
                                        } else {
                                            format!("Contactless DNIe (NFC) detected on {reader_names}. Enter the 6-digit CAN (bottom-right corner of the DNIe) to read certificates.")
                                        }}
                                    }
                                }
                                div { class: "actions",
                                    Input {
                                        id: "sign-dnie-can".to_owned(),
                                        r#type: "text".to_owned(),
                                        autocomplete: "off".to_owned(),
                                        maxlength: "6".to_owned(),
                                        placeholder: "123456".to_owned(),
                                        value: can_input(),
                                        disabled: busy(),
                                        oninput: move |event: FormEvent| {
                                            let digits: String = event
                                                .value()
                                                .chars()
                                                .filter(char::is_ascii_digit)
                                                .take(6)
                                                .collect();
                                            can_input.set(digits);
                                        },
                                    }
                                    Button {
                                        id: "sign-dnie-unlock-pace",
                                        variant: ButtonVariant::Primary,
                                        size: ButtonSize::Small,
                                        disabled: busy() || !can_valid,
                                        onclick: move |event| {
                                            if busy() || !can_valid {
                                                return;
                                            }
                                            let can_str = can_input().trim().to_owned();
                                            picker
                                                .write()
                                                .set_pace_can(Some(SecretString::from(can_str)));
                                            on_refresh.call(event);
                                        },
                                        {tr(spanish, "Desbloquear NFC", "Unlock NFC")}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if source == NativeSource::Pkcs11 && !detected_drivers.read().is_empty() {
                Alert { variant: AlertVariant::Info,
                    div { class: "stack",
                        p {
                            {tr(
                                spanish,
                                "Se han detectado controladores de tarjeta / DNIe instalados en el sistema:",
                                "System smart-card / DNIe drivers were detected:",
                            )}
                        }
                        for driver in detected_drivers.read().iter() {
                            {
                                let item = driver.clone();
                                let hash = hex(&driver.fingerprint);
                                rsx! {
                                    div { key: "inline-p11-{item.path.display()}", class: "actions",
                                        span { class: "technical-value", "{item.name} · SHA-256: {&hash[..16]}…" }
                                        Button {
                                            size: ButtonSize::Small,
                                            variant: ButtonVariant::Primary,
                                            disabled: busy() || authorizing_driver(),
                                            onclick: move |event| {
                                                if busy() || authorizing_driver() {
                                                    return;
                                                }
                                                authorizing_driver.set(true);
                                                let target = item.clone();
                                                spawn(async move {
                                                    let ok = tokio::task::spawn_blocking(move || {
                                                        crate::module_config::add_pinned(
                                                            target.name,
                                                            target.path,
                                                            target.fingerprint,
                                                        )
                                                        .is_ok()
                                                    })
                                                    .await
                                                    .unwrap_or(false);
                                                    authorizing_driver.set(false);
                                                    if ok {
                                                        detected_drivers.write().clear();
                                                        on_refresh.call(event);
                                                    }
                                                });
                                            },
                                            {tr(spanish, "Autorizar y cargar", "Authorize and load")}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if selectable_count > 0 {
                div { id: "sign-native-certificate", class: "cert-list", role: "group",
                    aria_label: tr(spanish, "Certificados disponibles", "Available certificates"),
                    for (index, entry) in state.entries.iter().enumerate() {
                        if entry.selectable(selection_only) {
                            {
                                let holder = holder_display(
                                    entry.assessment.as_ref(),
                                    tr(spanish, "Certificado", "Certificate"),
                                );
                                let issuer = entry
                                    .assessment
                                    .as_ref()
                                    .and_then(|a| a.issuer_name().map(ToOwned::to_owned));
                                let validity = validity_summary(entry.assessment.as_ref(), spanish);
                                let mut extra_parts = Vec::new();
                                let identity_source = entry.source(source);
                                if identity_source != source {
                                    extra_parts.push(source_label(identity_source, spanish).to_owned());
                                }
                                if let Some(module) = entry.location_label() {
                                    extra_parts.push(module.to_owned());
                                }
                                if matches!(
                                    entry.candidate.authentication(),
                                    Authentication::Pin | Authentication::PinAndCan
                                ) {
                                    if let Some(token) =
                                        PcscDnieProvider::selection_label(&entry.candidate)
                                            .or_else(|| Pkcs11Provider::selection_label(&entry.candidate))
                                    {
                                        extra_parts.push(token);
                                    }
                                }
                                if let Some(retries) = entry.candidate.pin_retries_left() {
                                    if retries >= 3 {
                                        extra_parts.push(if spanish {
                                            format!("{retries} intentos de PIN")
                                        } else {
                                            format!("{retries} PIN attempts")
                                        });
                                    }
                                }
                                if name_counts.get(&holder).copied().unwrap_or(0) > 1 {
                                    let fp = hex(entry.candidate.fingerprint());
                                    let short = &fp[..8.min(fp.len())];
                                    extra_parts.push(format!("#{short}"));
                                }
                                let extra = (!extra_parts.is_empty()).then(|| extra_parts.join(" · "));
                                let (badge_text, badge_variant) = candidate_badge(
                                    &entry.candidate,
                                    entry.assessment.as_ref(),
                                    true,
                                    entry.duplicate,
                                    entry.filtered_out,
                                    spanish,
                                );
                                rsx! {
                                    CertificateCard {
                                        key: "{generation}:{index}",
                                        holder,
                                        issuer,
                                        validity,
                                        extra,
                                        badge_text,
                                        badge_variant,
                                        selected: state.selected == Some(index),
                                        selectable: true,
                                        disabled: busy(),
                                        onclick: move |_| {
                                            if !busy() {
                                                on_selection_change.call(());
                                                picker.write().select_index(generation, index);
                                            }
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if unavailable_count > 0 {
                Button {
                    variant: ButtonVariant::Ghost,
                    size: ButtonSize::Small,
                    onclick: move |_| show_unavailable.toggle(),
                    if show_unavailable() {
                        {tr(spanish, "Ocultar no disponibles", "Hide unavailable")}
                    } else {
                        {tr(spanish, "Mostrar no disponibles", "Show unavailable")} " ({unavailable_count})"
                    }
                }
                if show_unavailable() {
                    div { class: "cert-list cert-list-muted",
                        for (index, entry) in state.entries.iter().enumerate() {
                            if !entry.selectable(selection_only) {
                                {
                                    let holder = holder_display(
                                        entry.assessment.as_ref(),
                                        tr(spanish, "Certificado ilegible", "Unreadable certificate"),
                                    );
                                    let issuer = entry
                                        .assessment
                                        .as_ref()
                                        .and_then(|a| a.issuer_name().map(ToOwned::to_owned));
                                    let validity = validity_summary(entry.assessment.as_ref(), spanish);
                                    let (badge_text, badge_variant) = candidate_badge(
                                        &entry.candidate,
                                        entry.assessment.as_ref(),
                                        false,
                                        entry.duplicate,
                                        entry.filtered_out,
                                        spanish,
                                    );
                                    rsx! {
                                        CertificateCard {
                                            key: "unavail-{generation}:{index}",
                                            holder,
                                            issuer,
                                            validity,
                                            extra: None,
                                            badge_text,
                                            badge_variant,
                                            selected: false,
                                            selectable: false,
                                            disabled: true,
                                            onclick: move |_| {},
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(entry) = state.selected.and_then(|index| state.entries.get(index)) {
                {
                    let token = PcscDnieProvider::selection_label(&entry.candidate)
                        .or_else(|| Pkcs11Provider::selection_label(&entry.candidate));
                    let location = [entry.location_label(), token.as_deref()]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join(" · ");
                    certificate_details(
                        &entry.candidate,
                        entry.assessment.as_ref(),
                        source_label(entry.source(source), spanish),
                        Some(&location),
                        spanish,
                    )
                }
                if entry.candidate.authentication() == Authentication::ProviderManaged {
                    p { class: "supporting-text",
                        {tr(spanish,
                            "El sistema puede pedir autorización en el último paso.",
                            "The system may request authorization when signing.")}
                    }
                }
            }

            if browser_store.is_some() && !busy() && (store_unavailable || no_certificates) {
                Button {
                    onclick: move |_| {
                        let outcome = if store_unavailable {
                            ReviewOutcome::StoreUnavailable
                        } else {
                            ReviewOutcome::NoCertificates
                        };
                        on_report_store_error.call(outcome);
                    },
                    {tr(spanish, "Finalizar solicitud", "End request")}
                }
            }
        }
    }
}

pub(super) struct BrowserDiscovery {
    pub reply: async_channel::Sender<ReviewOutcome>,
    pub requested: BrowserStore,
    pub on_outcome: EventHandler<ReviewOutcome>,
}

pub(super) fn load(
    mut picker: Signal<Picker>,
    mut busy: Signal<bool>,
    mut status: Signal<super::messages::Status>,
    source: Option<NativeSource>,
    cancellation: std::sync::Arc<std::sync::atomic::AtomicBool>,
    browser: Option<BrowserDiscovery>,
) {
    use super::messages::Status;
    use std::sync::atomic::Ordering;

    let selection_only = picker.peek().selection_only;
    let generation = picker.peek().generation.wrapping_add(1);
    let pace_can = if picker.peek().source == source {
        picker.peek().pace_can.clone()
    } else {
        None
    };
    picker.set(Picker {
        source,
        selection_only,
        generation,
        pace_can: pace_can.clone(),
        ..Default::default()
    });
    let Some(source) = source else {
        status.set(Status::Idle);
        return;
    };
    cancellation.store(false, Ordering::Release);
    busy.set(true);
    status.set(Status::Discovering);
    spawn(async move {
        let worker_cancellation = cancellation.clone();
        let reply = browser.as_ref().map(|browser| browser.reply.clone());
        let algorithm = browser
            .as_ref()
            .and_then(|browser| browser.requested.algorithm);
        let filters = browser
            .as_ref()
            .map(|browser| browser.requested.filters.clone())
            .unwrap_or_default();
        let sticky_fingerprint = browser
            .as_ref()
            .and_then(|browser| browser.requested.sticky_fingerprint);
        let is_browser = browser.is_some();
        let can_for_worker = pace_can.clone();
        let entries = tokio::task::spawn_blocking(move || {
            let cfg = crate::signing_config::load().unwrap_or_default();
            let agility = cfg.crypto_agility_policy();
            let effective_min_rsa = if is_browser && !cfg.crypto.enforce_on_browser {
                2048
            } else {
                agility.min_rsa_bits
            };
            discover_if_active_with_can(source, can_for_worker.as_ref(), &|| {
                worker_cancellation.load(Ordering::Acquire)
                    || reply.as_ref().is_some_and(|reply| reply.is_closed())
            })
            .map(|result| {
                (
                    entries_with_config(
                        result.certificates,
                        &result.locations,
                        SystemTime::now(),
                        &filters,
                        (!selection_only).then_some((&cfg.keystore, effective_min_rsa)),
                    )
                    .into_iter()
                    .filter(|entry| {
                        let capabilities = entry.candidate.capabilities();
                        let rsa_bits = entry.assessment.as_ref().and_then(|a| a.rsa_modulus_bits());
                        if let Some(requested) = algorithm {
                            if cfg.crypto.enforce_on_browser
                                && !agility.permits(requested, rsa_bits)
                            {
                                return false;
                            }
                            capabilities.is_empty()
                                || capabilities
                                    .iter()
                                    .any(|capability| capability.algorithm == requested)
                        } else if selection_only {
                            true
                        } else {
                            capabilities.is_empty()
                                || capabilities.iter().any(|capability| {
                                    agility.permits(capability.algorithm, rsa_bits)
                                })
                        }
                    })
                    .collect::<Vec<_>>(),
                    result.unavailable,
                    result.pace_prompts,
                )
            })
        })
        .await
        .unwrap_or(Err(Error::Task));
        if picker.peek().generation != generation {
            return;
        }
        let stopped = cancellation.load(Ordering::Acquire)
            || browser
                .as_ref()
                .is_some_and(|browser| browser.reply.is_closed());
        let mut outcome = None;
        {
            let mut state = picker.write();
            state.loaded = true;
            match entries {
                Err(error @ Error::Provider(ProviderError::Cleanup)) => {
                    status.set(Status::Failed(error));
                    outcome = Some(ReviewOutcome::Failed);
                }
                _ if stopped => {
                    status.set(Status::Cancelled);
                    outcome = Some(ReviewOutcome::Rejected);
                }
                Ok((entries, unavailable, pace_prompts)) => {
                    let selection_only = state.selection_only;
                    let has_selectable =
                        entries.iter().any(|entry| entry.selectable(selection_only));
                    if !has_selectable && pace_prompts.is_empty() {
                        outcome = Some(if !unavailable.is_empty() {
                            ReviewOutcome::StoreUnavailable
                        } else {
                            ReviewOutcome::NoCertificates
                        });
                    } else if has_selectable {
                        state.selected = choose_preselected_index(
                            &entries,
                            selection_only,
                            is_browser,
                            sticky_fingerprint,
                        );
                    }
                    state.entries = entries;
                    state.unavailable = unavailable;
                    state.pace_prompts = pace_prompts;
                    status.set(Status::Idle);
                }
                Err(error) => {
                    let can_failed = matches!(
                        error,
                        Error::Provider(ProviderError::Worker(WorkerError::TokenCanIncorrect))
                    );
                    if can_failed {
                        state.pace_can = None;
                    }
                    state.load_error = Some(error);
                    if !can_failed {
                        outcome = Some(ReviewOutcome::StoreUnavailable);
                    }
                    status.set(Status::Idle);
                }
            }
        }
        busy.set(false);
        if let (Some(browser), Some(outcome)) = (browser, outcome) {
            let store = browser.requested.store;
            let mut alternatives =
                browser_allows_file(store) || NativeSource::for_browser(store).len() > 1;
            if !alternatives
                && source == NativeSource::Pkcs11
                && outcome == ReviewOutcome::StoreUnavailable
            {
                // Keep the signing view open when an official system smart-card driver is
                // installed so the user can authorize and pin it in one click.
                alternatives =
                    tokio::task::spawn_blocking(crate::module_config::detect_system_modules)
                        .await
                        .is_ok_and(|drivers| !drivers.is_empty());
            }
            if !alternatives || matches!(outcome, ReviewOutcome::Rejected | ReviewOutcome::Failed) {
                browser.on_outcome.call(outcome);
            }
        }
    });
}

fn choose_preselected_index(
    entries: &[Entry],
    selection_only: bool,
    is_browser: bool,
    sticky_fingerprint: Option<[u8; 32]>,
) -> Option<usize> {
    if let Some(fp) = sticky_fingerprint {
        let mut matches = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                entry.selectable(selection_only) && entry.candidate.fingerprint() == &fp
            })
            .map(|(idx, _)| idx);
        if let (Some(idx), None) = (matches.next(), matches.next()) {
            return Some(idx);
        }
    }
    if !is_browser {
        let mut selectable = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.selectable(selection_only))
            .map(|(idx, _)| idx);
        if let (Some(idx), None) = (selectable.next(), selectable.next()) {
            return Some(idx);
        }
    }
    None
}

#[cfg(test)]
fn entries(
    candidates: Vec<CertificateCandidate>,
    locations: &HashMap<firmica_providers::ProviderId, ProviderLocation>,
    now: SystemTime,
    filters: &CertificateFilters,
) -> Vec<Entry> {
    entries_with_config(candidates, locations, now, filters, None)
}

fn entries_with_config(
    candidates: Vec<CertificateCandidate>,
    locations: &HashMap<firmica_providers::ProviderId, ProviderLocation>,
    now: SystemTime,
    filters: &CertificateFilters,
    user_filter: Option<(&crate::signing_config::KeystoreConfig, u32)>,
) -> Vec<Entry> {
    let mut key_counts = HashMap::new();
    for candidate in &candidates {
        *key_counts
            .entry(candidate.reference().clone())
            .or_insert(0usize) += 1;
    }
    candidates
        .into_iter()
        .map(|candidate| {
            let duplicate = key_counts
                .get(candidate.reference())
                .is_some_and(|count| *count > 1);
            let assessment =
                assess_document_signing(&candidate.identity().certificate_der, now).ok();
            let browser_filtered = !filters.is_empty()
                && !assessment
                    .as_ref()
                    .is_some_and(|a| matches_certificate_filters(a, filters));
            let user_filtered = user_filter.is_some_and(|(ks, min_bits)| {
                !assessment
                    .as_ref()
                    .is_some_and(|a| ks.matches_certificate(a, min_bits))
            });
            let filtered_out = browser_filtered || user_filtered;
            Entry {
                location: locations.get(candidate.reference().provider()).cloned(),
                candidate,
                assessment,
                duplicate,
                filtered_out,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_providers::{Authentication, IdentityReference, ProviderId};
    use firmica_signing::{CertificateIdentity, InputKind, SigningCapability};
    use std::time::{Duration, UNIX_EPOCH};

    const CERTIFICATE: &[u8] =
        include_bytes!("../../../../../tests/fixtures/certificates/document-signer.der");
    const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;

    fn candidate(key: u8, signable: bool) -> CertificateCandidate {
        CertificateCandidate::new(
            IdentityReference::new(ProviderId::new("synthetic"), vec![key]),
            CertificateIdentity {
                certificate_der: CERTIFICATE.to_vec(),
                additional_certificates: vec![],
            },
            if signable {
                vec![SigningCapability {
                    algorithm: ALGORITHM,
                    input: InputKind::Sha256Digest,
                }]
            } else {
                vec![]
            },
            if signable {
                Authentication::ProviderManaged
            } else {
                Authentication::None
            },
            if signable {
                Availability::Locked
            } else {
                Availability::PublicOnly
            },
        )
    }

    #[test]
    fn picker_rejects_previous_generations_and_public_only_rows() {
        let time = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut picker = Picker {
            source: Some(NativeSource::ALL[0]),
            generation: 2,
            entries: entries(
                vec![candidate(1, true), candidate(2, false)],
                &HashMap::new(),
                time,
                &CertificateFilters::default(),
            ),
            ..Default::default()
        };
        picker.select_index(1, 0);
        assert!(picker.selected().is_none());
        picker.select_index(2, 1);
        assert_eq!(picker.selected, Some(1));
        assert!(picker.selected().is_none());
        assert!(!picker.has_selection());
        picker.select_index(2, 0);
        let (store, selected) = picker.selected().unwrap();
        assert_eq!(store, NativeSource::ALL[0]);
        assert_eq!(selected.reference().key(), &[1]);
        assert_eq!(picker.algorithm(), Some(ALGORITHM));
    }

    #[test]
    fn picker_distinguishes_key_references_for_the_same_certificate() {
        let time = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut picker = Picker {
            source: Some(NativeSource::ALL[0]),
            entries: entries(
                vec![candidate(1, true), candidate(2, true), candidate(1, true)],
                &HashMap::new(),
                time,
                &CertificateFilters::default(),
            ),
            ..Default::default()
        };
        picker.select_index(0, 0);
        assert!(picker.selected().is_none());
        picker.select_index(0, 1);
        assert_eq!(picker.selected().unwrap().1.reference().key(), &[2]);
        picker.select_index(0, 2);
        assert!(picker.selected().is_none());
    }

    #[test]
    fn picker_keeps_pkcs11_references_distinct_before_mechanism_discovery() {
        let time = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let candidates = [
            b"pkcs11:token=A;serial=01;id=%FF;type=cert".as_slice(),
            b"pkcs11:token=B;serial=02;id=%FF;type=cert".as_slice(),
        ]
        .into_iter()
        .map(|uri| {
            CertificateCandidate::new(
                IdentityReference::new(ProviderId::new("synthetic"), uri.to_vec()),
                CertificateIdentity {
                    certificate_der: CERTIFICATE.to_vec(),
                    additional_certificates: vec![],
                },
                vec![],
                Authentication::Pin,
                Availability::Locked,
            )
        })
        .collect();
        let mut picker = Picker {
            source: Some(NativeSource::Pkcs11),
            entries: entries(
                candidates,
                &HashMap::new(),
                time,
                &CertificateFilters::default(),
            ),
            ..Default::default()
        };
        picker.select_index(0, 1);
        assert!(picker.has_selection());
        assert_eq!(picker.algorithm(), None);
        let (_, selected) = picker.selected().unwrap();
        assert!(Pkcs11Provider::selection_label(&selected)
            .unwrap()
            .starts_with("B · 02"));
    }

    #[test]
    fn picker_filters_out_non_matching_certificates() {
        use base64::{engine::general_purpose::URL_SAFE, Engine};
        use firmica_protocol::{signing::SelectCertRequest, ProtocolRequest};

        let time = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let encoded = URL_SAFE.encode("filters=subject.contains:unmatched-holder-xyz");
        let uri =
            ProtocolRequest::parse(&format!("afirma://selectcert?ver=4&properties={encoded}"))
                .unwrap();
        let filters = SelectCertRequest::decode(&uri).unwrap().filters().clone();
        let mut picker = Picker {
            source: Some(NativeSource::ALL[0]),
            entries: entries(vec![candidate(1, true)], &HashMap::new(), time, &filters),
            ..Default::default()
        };
        picker.select_index(0, 0);
        assert!(picker.entries[0].filtered_out);
        assert!(!picker.has_selection());
        assert!(picker.selected().is_none());
    }

    #[test]
    fn picker_for_selection_allows_non_signing_certificates_unless_filtered() {
        use base64::{engine::general_purpose::URL_SAFE, Engine};
        use firmica_protocol::{signing::SelectCertRequest, ProtocolRequest};

        // Far-future timestamp makes `permits_local_signing()` false (expired) while
        // keeping the parsed X.509 assessment valid.
        let expired_time = UNIX_EPOCH + Duration::from_secs(4_000_000_000);

        // Signing picker rejects public-only / expired certificates.
        let mut signing_picker = Picker {
            source: Some(NativeSource::ALL[0]),
            entries: entries(
                vec![candidate(1, false)],
                &HashMap::new(),
                expired_time,
                &CertificateFilters::default(),
            ),
            ..Default::default()
        };
        signing_picker.select_index(0, 0);
        assert!(!signing_picker.has_selection());

        // Selection-only picker (`selectcert`) allows them when unfiltered.
        let mut select_picker = Picker {
            source: Some(NativeSource::ALL[0]),
            selection_only: true,
            entries: entries(
                vec![candidate(1, false)],
                &HashMap::new(),
                expired_time,
                &CertificateFilters::default(),
            ),
            ..Default::default()
        };
        select_picker.select_index(0, 0);
        assert!(select_picker.has_selection());
        assert!(select_picker.selected_public_certificate(false).is_some());

        // If the portal explicitly asks for `filters=signingcert:`, selection-only respects it.
        let encoded = URL_SAFE.encode("filters=signingcert:");
        let uri =
            ProtocolRequest::parse(&format!("afirma://selectcert?ver=4&properties={encoded}"))
                .unwrap();
        let filters = SelectCertRequest::decode(&uri).unwrap().filters().clone();
        let mut filtered_select = Picker {
            source: Some(NativeSource::ALL[0]),
            selection_only: true,
            entries: entries(
                vec![candidate(1, false)],
                &HashMap::new(),
                expired_time,
                &filters,
            ),
            ..Default::default()
        };
        filtered_select.select_index(0, 0);
        assert!(filtered_select.entries[0].filtered_out);
        assert!(!filtered_select.has_selection());
    }

    #[test]
    fn sticky_fingerprint_preselects_unique_matching_browser_certificate_only() {
        let time = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let single = entries(
            vec![candidate(1, true)],
            &HashMap::new(),
            time,
            &CertificateFilters::default(),
        );
        let fp = *single[0].candidate.fingerprint();
        // Browser request without sticky never auto-selects.
        assert_eq!(choose_preselected_index(&single, false, true, None), None);
        // Browser request with matching sticky fingerprint pre-selects it (non-authorizing).
        assert_eq!(
            choose_preselected_index(&single, false, true, Some(fp)),
            Some(0)
        );
        // Non-matching sticky fingerprint leaves selection empty.
        assert_eq!(
            choose_preselected_index(&single, false, true, Some([0u8; 32])),
            None
        );
        // Ambiguous duplicate certs with same fingerprint never auto-select.
        let two = entries(
            vec![candidate(1, true), candidate(2, true)],
            &HashMap::new(),
            time,
            &CertificateFilters::default(),
        );
        assert_eq!(choose_preselected_index(&two, false, true, Some(fp)), None);
        // Local signing with a single selectable cert still pre-selects.
        assert_eq!(
            choose_preselected_index(&single, false, false, None),
            Some(0)
        );
    }
}
