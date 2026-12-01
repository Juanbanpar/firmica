use super::{
    review::{algorithm_name, hex},
    selection::certificate_details,
    tr, BUTTON, FIELD,
};
use crate::signing::{
    native::{browser_allows_file, discover_if_active, NativeSource, ProviderLocation},
    Error,
};
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_protocol::signing::CertificateStore;
use firmica_providers::{
    pkcs11::Pkcs11Provider, Authentication, Availability, CertificateCandidate,
    Error as ProviderError,
};
use firmica_signing::SignatureAlgorithm;
use firmica_validation::{assess_document_signing, CertificateAssessment};
use std::{collections::HashMap, time::SystemTime};

#[derive(Default)]
pub(super) struct Picker {
    source: Option<NativeSource>,
    generation: u64,
    entries: Vec<Entry>,
    selected: Option<usize>,
    load_error: Option<Error>,
    unavailable: Vec<NativeSource>,
    loaded: bool,
}

struct Entry {
    candidate: CertificateCandidate,
    assessment: Option<CertificateAssessment>,
    duplicate: bool,
    location: Option<ProviderLocation>,
}

impl Entry {
    fn selectable(&self) -> bool {
        !self.duplicate
            && matches!(
                self.candidate.availability(),
                Availability::Available | Availability::Locked
            )
            && self
                .assessment
                .as_ref()
                .is_some_and(CertificateAssessment::permits_local_signing)
            && (self.candidate.authentication() == Authentication::Pin
                || !self.candidate.capabilities().is_empty())
    }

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

    fn label(&self, source: NativeSource, spanish: bool) -> String {
        let subject = self.assessment.as_ref().map_or_else(
            || tr(spanish, "Certificado ilegible", "Unreadable certificate"),
            CertificateAssessment::subject,
        );
        let status = if self.duplicate {
            tr(spanish, "selección ambigua", "ambiguous selection")
        } else if self.selectable() {
            self.algorithm().map_or_else(
                || {
                    tr(
                        spanish,
                        "requiere autenticación del token",
                        "token authentication required",
                    )
                },
                algorithm_name,
            )
        } else if self.candidate.availability() == Availability::PublicOnly {
            tr(spanish, "sin clave privada", "no private key")
        } else if self.candidate.capabilities().is_empty() {
            tr(
                spanish,
                "clave no disponible o incompatible",
                "key unavailable or unsupported",
            )
        } else {
            tr(spanish, "restricciones locales", "local restrictions")
        };
        let mut label = format!(
            "{subject} · {status} · {}",
            hex(self.candidate.fingerprint())
        );
        let identity_source = self.source(source);
        if identity_source != source {
            label.push_str(" · ");
            label.push_str(source_label(identity_source, spanish));
        }
        if let Some(module) = self.location_label() {
            label.push_str(" · ");
            label.push_str(module);
        }
        if self.candidate.authentication() == Authentication::Pin {
            if let Some(token) = Pkcs11Provider::selection_label(&self.candidate) {
                label.push_str(" · ");
                label.push_str(&token);
            }
        }
        label
    }
}

impl Picker {
    pub(super) fn for_source(source: Option<NativeSource>) -> Self {
        Self {
            source,
            ..Self::default()
        }
    }

    pub(super) fn source(&self) -> Option<NativeSource> {
        self.source
    }

    pub(super) fn selected(&self) -> Option<(NativeSource, CertificateCandidate)> {
        let source = self.source?;
        let entry = self.entries.get(self.selected?)?;
        entry
            .selectable()
            .then(|| (source, entry.candidate.clone()))
    }

    pub(super) fn has_selection(&self) -> bool {
        self.selected
            .and_then(|index| self.entries.get(index))
            .is_some_and(Entry::selectable)
    }

    pub(super) fn authentication(&self) -> Option<Authentication> {
        Some(
            self.entries
                .get(self.selected?)
                .filter(|entry| entry.selectable())?
                .candidate
                .authentication(),
        )
    }

    pub(super) fn algorithm(&self) -> Option<SignatureAlgorithm> {
        self.entries
            .get(self.selected?)
            .filter(|entry| entry.selectable())?
            .algorithm()
    }

    pub(super) fn clear_selection(&mut self) {
        self.selected = None;
    }

    fn select(&mut self, value: &str) {
        self.selected = value
            .split_once(':')
            .filter(|(generation, _)| generation.parse::<u64>() == Ok(self.generation))
            .and_then(|(_, index)| index.parse::<usize>().ok())
            .filter(|&index| self.entries.get(index).is_some());
    }
}

pub(super) fn source_label(source: NativeSource, spanish: bool) -> &'static str {
    match source {
        #[cfg(windows)]
        NativeSource::CurrentUser => tr(
            spanish,
            "Windows · Usuario actual",
            "Windows · Current User",
        ),
        #[cfg(windows)]
        NativeSource::LocalMachine => {
            tr(spanish, "Windows · Equipo local", "Windows · Local Machine")
        }
        #[cfg(windows)]
        NativeSource::WindowsPersonal => tr(
            spanish,
            "Almacenes personales de Windows",
            "Windows personal stores",
        ),
        #[cfg(target_os = "macos")]
        NativeSource::Keychain => tr(spanish, "Llavero de macOS", "macOS Keychain"),
        #[cfg(target_os = "linux")]
        NativeSource::SharedNss => tr(spanish, "NSS compartido", "Shared NSS"),
        NativeSource::Firefox => tr(spanish, "Perfil de Firefox", "Firefox profile"),
        NativeSource::MozillaWithOs => tr(
            spanish,
            "Almacenes combinados de Mozilla",
            "Combined Mozilla stores",
        ),
        NativeSource::Pkcs11 => tr(spanish, "Token PKCS#11", "PKCS#11 token"),
    }
}

pub(super) fn source_value(source: NativeSource) -> &'static str {
    match source {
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
        NativeSource::Pkcs11 => "pkcs11",
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) struct BrowserStore {
    pub store: CertificateStore,
    pub algorithm: SignatureAlgorithm,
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
    let state = picker.read();
    let source = state.source;
    let generation = state.generation;
    let store_unavailable = state.load_error.is_some()
        || (!state.unavailable.is_empty() && state.entries.iter().all(|entry| !entry.selectable()));
    let no_certificates = state.loaded && state.entries.iter().all(|entry| !entry.selectable());
    let selected = state
        .selected
        .map(|index| format!("{generation}:{index}"))
        .unwrap_or_default();
    let firefox_setup =
        (browser_store.is_none() && source == Some(NativeSource::Firefox)).then(|| {
            rsx! {
                Link { class: "underline", to: crate::Route::NssSetup {},
                    {tr(spanish, "Elegir perfil de Firefox", "Choose Firefox profile")}
                }
            }
        });

    rsx! {
        if let Some(source) = source {
            if browser_store.is_none() && source == NativeSource::Pkcs11 {
                Link { class: "underline", to: crate::Route::Pkcs11Setup {},
                    {tr(spanish, "Configurar módulos PKCS#11", "Manage PKCS#11 modules")}
                }
            }
            {firefox_setup}
            if !state.unavailable.is_empty() {
                p { role: "alert",
                    {tr(spanish, "Almacenes no disponibles", "Unavailable certificate stores")} " · "
                    {state.unavailable.iter().map(|source| source_label(*source, spanish)).collect::<Vec<_>>().join(", ")}
                }
            }
            label { class: "block", {tr(spanish, "Certificado", "Certificate")}
                select { id: "sign-native-certificate", class: FIELD, value: selected,
                    disabled: busy() || state.entries.is_empty(),
                    onchange: move |event| {
                        if !busy() {
                            on_selection_change.call(());
                            picker.write().select(&event.value());
                        }
                    },
                    option { value: "", {tr(spanish, "Selecciona un certificado", "Select a certificate")} }
                    for (index, entry) in state.entries.iter().enumerate() {
                        option { key: "{generation}:{index}", value: "{generation}:{index}",
                            {entry.label(source, spanish)}
                        }
                    }
                }
            }
            if let Some(entry) = state.selected.and_then(|index| state.entries.get(index)) {
                {
                    let token = Pkcs11Provider::selection_label(&entry.candidate);
                    let location = [entry.location_label(), token.as_deref()]
                        .into_iter().flatten().collect::<Vec<_>>().join(" · ");
                    certificate_details(&entry.candidate, entry.assessment.as_ref(), source_label(entry.source(source), spanish), Some(&location), spanish)
                }
                if entry.candidate.authentication() == Authentication::ProviderManaged {
                    p { class: "text-sm", {tr(spanish,
                    "El sistema puede solicitar autorización al firmar.",
                    "The system may ask for authorization when you sign.")}
                    }
                }
            }
            if busy() && state.entries.is_empty() {
                p { role: "status", {tr(spanish, "Cargando certificados…", "Loading certificates…")} }
            } else if let Some(error) = &state.load_error {
                p { role: "alert",
                    if matches!(error, Error::Provider(ProviderError::AuthenticationRequired)) {
                        {tr(spanish, "Desbloquea el almacén de certificados y actualiza la lista.", "Unlock the certificate store and refresh the list.")}
                    } else if matches!(error, Error::Provider(ProviderError::Worker(firmica_providers::pkcs12::WorkerError::NssRuntime))) {
                        {super::messages::nss_runtime_unavailable(spanish)}
                    } else {
                        {tr(spanish, "No se pudo leer el almacén de certificados.", "The certificate store could not be read.")}
                    }
                }
            } else if no_certificates {
                p { role: "status", {tr(spanish,
                    "No hay certificados disponibles para firmar en este almacén.",
                    "This store has no certificates available for signing.")}
                }
            }
            button { id: "sign-native-refresh", class: BUTTON, r#type: "button", disabled: busy(),
                onclick: move |event| { if !busy() { on_refresh.call(event); } },
                if state.loaded {
                    {tr(spanish, "Actualizar certificados", "Refresh certificates")}
                } else {
                    {tr(spanish, "Cargar certificados", "Load certificates")}
                }
            }
            if browser_store.is_some() && !busy() && (store_unavailable || no_certificates) {
                button { class: BUTTON, r#type: "button",
                    onclick: move |_| {
                        let outcome = if store_unavailable { ReviewOutcome::StoreUnavailable } else { ReviewOutcome::NoCertificates };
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

    let generation = picker.peek().generation.wrapping_add(1);
    picker.set(Picker {
        source,
        generation,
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
        let algorithm = browser.as_ref().map(|browser| browser.requested.algorithm);
        let entries = tokio::task::spawn_blocking(move || {
            discover_if_active(source, &|| {
                worker_cancellation.load(Ordering::Acquire)
                    || reply.as_ref().is_some_and(|reply| reply.is_closed())
            })
            .map(|result| {
                (
                    entries(result.certificates, &result.locations, SystemTime::now())
                        .into_iter()
                        .filter(|entry| {
                            algorithm.is_none_or(|algorithm| {
                                let capabilities = entry.candidate.capabilities();
                                capabilities.is_empty()
                                    || capabilities
                                        .iter()
                                        .any(|capability| capability.algorithm == algorithm)
                            })
                        })
                        .collect::<Vec<_>>(),
                    result.unavailable,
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
        let mut state = picker.write();
        state.loaded = true;
        let mut outcome = None;
        match entries {
            Err(
                error @ Error::Provider(
                    ProviderError::Cleanup
                    | ProviderError::Worker(firmica_providers::pkcs12::WorkerError::CleanupFailed),
                ),
            ) => {
                status.set(Status::Failed(error));
                outcome = Some(ReviewOutcome::Failed);
            }
            _ if stopped => {
                status.set(Status::Cancelled);
                outcome = Some(ReviewOutcome::Rejected);
            }
            Ok((entries, unavailable)) => {
                if entries.iter().all(|entry| !entry.selectable()) {
                    outcome = Some(if !unavailable.is_empty() {
                        ReviewOutcome::StoreUnavailable
                    } else {
                        ReviewOutcome::NoCertificates
                    });
                }
                state.entries = entries;
                state.unavailable = unavailable;
                status.set(Status::Idle);
            }
            Err(error) => {
                state.load_error = Some(error);
                outcome = Some(ReviewOutcome::StoreUnavailable);
                status.set(Status::Idle);
            }
        }
        drop(state);
        busy.set(false);
        if let (Some(browser), Some(outcome)) = (browser, outcome) {
            let store = browser.requested.store;
            let alternatives =
                browser_allows_file(store) || NativeSource::for_browser(store).len() > 1;
            if !alternatives || matches!(outcome, ReviewOutcome::Rejected | ReviewOutcome::Failed) {
                browser.on_outcome.call(outcome);
            }
        }
    });
}

fn entries(
    candidates: Vec<CertificateCandidate>,
    locations: &HashMap<firmica_providers::ProviderId, ProviderLocation>,
    now: SystemTime,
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
            Entry {
                location: locations.get(candidate.reference().provider()).cloned(),
                candidate,
                assessment,
                duplicate,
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
        include_bytes!("../../../../../crates/core/src/signing/fixtures/document-signer.der");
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
            ),
            ..Default::default()
        };
        picker.select("1:0");
        assert!(picker.selected().is_none());
        picker.select("2:1");
        assert_eq!(picker.selected, Some(1));
        assert!(picker.selected().is_none());
        assert!(!picker.has_selection());
        picker.select("2:0");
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
            ),
            ..Default::default()
        };
        picker.select("0:0");
        assert!(picker.selected().is_none());
        picker.select("0:1");
        assert_eq!(picker.selected().unwrap().1.reference().key(), &[2]);
        picker.select("0:2");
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
            entries: entries(candidates, &HashMap::new(), time),
            ..Default::default()
        };
        picker.select("0:1");
        assert!(picker.has_selection());
        assert_eq!(picker.algorithm(), None);
        let (_, selected) = picker.selected().unwrap();
        assert!(Pkcs11Provider::selection_label(&selected)
            .unwrap()
            .starts_with("B · 02"));
    }
}
