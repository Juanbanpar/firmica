use dioxus::prelude::*;

use firmica_core::preferences::{AppPreferences, SignatureLevel};
use ui::{
    tr, Alert, AlertVariant, AppIcon, Button, ButtonVariant, Card, CheckField, Icon, Input, Item,
    Navbar, PageHeading, PreferencesPanel, PreferencesRoot,
};
#[cfg(any(target_os = "android", target_os = "ios"))]
use ui::{DiagnosticCheck, DiagnosticStatus};
use views::Home;

#[cfg(any(target_os = "android", target_os = "ios", test))]
mod browser_signing;
mod views;

// Host tests also compile the JNI API boundary; Android runtime tests remain separate.
#[cfg(any(target_os = "android", test))]
mod android;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
enum Route {
    #[layout(MobileNavbar)]
    #[route("/")]
    Home {},
    #[route("/verify")]
    Verify {},
    #[route("/settings")]
    Settings {},
    #[route("/diagnostics")]
    Diagnostics {},
}

#[derive(Clone, Copy)]
struct FlowNavigation(Signal<bool>);

static INBOX: std::sync::OnceLock<firmica_core::Inbox> = std::sync::OnceLock::new();

#[cfg(target_os = "android")]
fn open_android_pdf(bytes: &[u8], display_name: &str) -> Result<(), &'static str> {
    let activity = android::signing::Activity::current().ok_or("no-activity")?;
    activity
        .open_external_pdf(bytes, display_name)
        .map_err(|_| "open-failed")
}

fn main() {
    #[cfg(target_os = "android")]
    ui::register_external_pdf_opener(open_android_pdf);
    #[cfg(target_os = "ios")]
    ui::register_external_pdf_opener(mobile::ios::documents::preview_pdf);

    let config = dioxus::mobile::Config::new().with_custom_event_handler(|event, _| {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        match event {
            dioxus::mobile::tao::event::Event::Resumed => browser_signing::foreground(true),
            dioxus::mobile::tao::event::Event::Suspended => browser_signing::foreground(false),
            _ => {}
        }
        // Tao emits this for iOS custom URLs; Android uses the activity/JNI adapter.
        if let dioxus::mobile::tao::event::Event::Opened { urls } = event {
            for url in urls {
                receive_invocation(url.as_str());
            }
        }
    });
    dioxus::LaunchBuilder::mobile().with_cfg(config).launch(App);
}

/// Share the parser/queue boundary between native URL events and Android JNI.
fn receive_invocation(uri: &str) -> bool {
    let Ok(request) = firmica_protocol::ProtocolRequest::parse(uri) else {
        return false;
    };
    #[cfg(any(target_os = "android", target_os = "ios"))]
    if matches!(
        request.operation,
        firmica_protocol::Operation::Sign
            | firmica_protocol::Operation::Cosign
            | firmica_protocol::Operation::Countersign
    ) && ["id", "rid", "fileid", "rtservlet", "stservlet", "cipher"]
        .into_iter()
        .any(|field| request.parameter(field).is_some())
    {
        return browser_signing::receive(request);
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    if browser_signing::LocalDraft::active() {
        return false;
    }
    INBOX
        .get_or_init(Default::default)
        .sender
        .try_send(firmica_core::IncomingReview {
            request,
            browser_origin: None,
            reply: None,
        })
        .is_ok()
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn mobile_storage_dir() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "android")]
    {
        android::signing::Activity::current().and_then(|a| a.app_files_dir())
    }
    #[cfg(target_os = "ios")]
    {
        mobile::config::ios_storage_dir()
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn load_mobile_preferences() -> AppPreferences {
    mobile_storage_dir()
        .and_then(|dir| mobile::config::load_from_dir(&dir).ok())
        .unwrap_or_default()
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn load_mobile_preferences() -> AppPreferences {
    AppPreferences::default()
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn save_mobile_preferences(prefs: &AppPreferences) -> Result<(), String> {
    let dir = mobile_storage_dir().ok_or_else(|| "storage directory unavailable".to_owned())?;
    mobile::config::save_to_dir(&dir, prefs).map_err(|e| e.to_string())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn save_mobile_preferences(prefs: &AppPreferences) -> Result<(), String> {
    prefs.validate().map_err(|e| e.to_string())
}

#[component]
fn App() -> Element {
    let input = use_signal(|| None);
    use_context_provider(|| ui::VerificationInput(input));
    use_context_provider(|| INBOX.get_or_init(Default::default).clone());
    let flow = use_signal(|| false);
    use_context_provider(|| FlowNavigation(flow));
    #[cfg(all(
        target_os = "ios",
        target_abi = "sim",
        debug_assertions,
        feature = "ios-simulator-checks"
    ))]
    use_future(|| async {
        if let Some(output) = std::env::var_os("FIRMICA_IOS_TEST_OUTPUT") {
            tokio::task::spawn_blocking(move || {
                mobile::ios::run_simulator_checks(std::path::Path::new(&output));
            })
            .await
            .expect("run simulator signing checks");
        }
    });
    rsx! {
        ui::Stylesheet {}

        document::Meta { name: "viewport", content: "width=device-width, initial-scale=1, viewport-fit=cover" }
        PreferencesRoot { Router::<Route> {} }
    }
}

#[component]
fn MobileNavbar() -> Element {
    let es = ui::use_spanish();
    let route = use_route::<Route>();
    let verifying = matches!(route, Route::Verify {});
    let signing = matches!(route, Route::Home {});
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let browser_redirect = (!signing).then(|| rsx! { BrowserSigningRedirect {} });
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let browser_redirect = None::<Element>;
    let in_workflow = use_context::<FlowNavigation>().0;
    let focused = signing && in_workflow();
    let subpage = matches!(route, Route::Diagnostics {});
    rsx! {
        div { class: "app-shell mobile-shell", "data-focused": (focused || subpage).to_string(),
            if subpage {
                header { class: "mobile-toolbar",
                    Link { to: Route::Settings {}, class: "toolbar-back", "data-native-back": "true",
                        AppIcon { icon: Icon::Back }
                        {tr(es, "Ajustes", "Settings")}
                    }
                }
            } else if !focused {
                header { class: "mobile-toolbar app-brand",
                    span { class: "brand-mark", AppIcon { icon: Icon::Sign } }
                    span { "Firmica" }
                }
            }
            {browser_redirect}
            div { class: "app-content", Outlet::<Route> {} }
            if !focused && !subpage {
                Navbar {
                    Link { to: Route::Home {}, aria_current: signing.then_some("page"), "data-native-back": (!signing).then_some("true"),
                        Item { label: tr(es, "Firmar", "Sign").to_owned(), icon: Icon::Sign }
                    }
                    Link { to: Route::Verify {}, aria_current: verifying.then_some("page"),
                        Item { label: tr(es, "Verificar", "Verify").to_owned(), icon: Icon::Verify }
                    }
                    Link { to: Route::Settings {}, aria_current: (!verifying && !signing).then_some("page"),
                        Item { label: tr(es, "Ajustes", "Settings").to_owned(), icon: Icon::Settings }
                    }
                }
            }
        }
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn collect_mobile_diagnostics(es: bool) -> Vec<DiagnosticCheck> {
    let mut checks = Vec::new();
    checks.push(DiagnosticCheck {
        label: tr(es, "Versión de Firmica", "Firmica version").to_owned(),
        status: DiagnosticStatus::Info,
        detail: env!("CARGO_PKG_VERSION").to_owned(),
    });

    #[cfg(target_os = "android")]
    {
        let nfc_row = match android::nfc::hardware_state() {
            android::nfc::NfcHardwareState::Enabled => (
                DiagnosticStatus::Ok,
                tr(
                    es,
                    "NFC activo y listo para DNIe 3.0 / 4.0",
                    "NFC enabled and ready for DNIe 3.0 / 4.0",
                ),
            ),
            android::nfc::NfcHardwareState::Disabled => (
                DiagnosticStatus::Warn,
                tr(
                    es,
                    "NFC presente pero desactivado en Ajustes de Android",
                    "NFC hardware present but turned off in Android Settings",
                ),
            ),
            android::nfc::NfcHardwareState::Unsupported => (
                DiagnosticStatus::Unavailable,
                tr(
                    es,
                    "Este dispositivo no dispone de hardware NFC",
                    "This device has no NFC hardware",
                ),
            ),
        };
        checks.push(DiagnosticCheck {
            label: tr(
                es,
                "Lector NFC (DNIe sin contacto)",
                "NFC reader (contactless DNIe)",
            )
            .to_owned(),
            status: nfc_row.0,
            detail: nfc_row.1.to_owned(),
        });

        let (secure, managed_count) = android::signing::Activity::current()
            .map(|a| (a.is_device_secure(), a.managed_identity_count()))
            .unwrap_or((false, 0));
        checks.push(DiagnosticCheck {
            label: tr(
                es,
                "Biometría / bloqueo de pantalla",
                "Biometrics / screen lock",
            )
            .to_owned(),
            status: if secure {
                DiagnosticStatus::Ok
            } else {
                DiagnosticStatus::Warn
            },
            detail: if secure {
                tr(
                    es,
                    "Bloqueo seguro activo (necesario para certificados importados)",
                    "Secure screen lock enabled (required for imported certificates)",
                )
                .to_owned()
            } else {
                tr(
                    es,
                    "Sin bloqueo de pantalla configurado",
                    "No screen lock configured",
                )
                .to_owned()
            },
        });
        checks.push(DiagnosticCheck {
            label: tr(
                es,
                "Certificados importados (.p12)",
                "Imported certificates (.p12)",
            )
            .to_owned(),
            status: if managed_count > 0 {
                DiagnosticStatus::Ok
            } else {
                DiagnosticStatus::Info
            },
            detail: if es {
                format!("{managed_count} certificado(s) guardado(s) en el llavero de Android")
            } else {
                format!("{managed_count} certificate(s) stored in Android KeyStore")
            },
        });
    }

    #[cfg(target_os = "ios")]
    {
        let nfc_ok = mobile::ios::nfc::available();
        checks.push(DiagnosticCheck {
            label: tr(
                es,
                "CoreNFC (DNIe sin contacto)",
                "CoreNFC (contactless DNIe)",
            )
            .to_owned(),
            status: if nfc_ok {
                DiagnosticStatus::Ok
            } else {
                DiagnosticStatus::Unavailable
            },
            detail: if nfc_ok {
                tr(
                    es,
                    "CoreNFC disponible para DNIe 3.0 / 4.0",
                    "CoreNFC available for DNIe 3.0 / 4.0",
                )
                .to_owned()
            } else {
                tr(
                    es,
                    "No disponible en este dispositivo o simulador",
                    "Unavailable on this device or simulator",
                )
                .to_owned()
            },
        });
        let stored_count = mobile::ios::Keychain::identities()
            .map(|v| v.len())
            .unwrap_or(0);
        checks.push(DiagnosticCheck {
            label: tr(es, "Llavero de iOS (Firmica)", "iOS Keychain (Firmica)").to_owned(),
            status: if stored_count > 0 {
                DiagnosticStatus::Ok
            } else {
                DiagnosticStatus::Info
            },
            detail: if es {
                format!("{stored_count} certificado(s) importado(s)")
            } else {
                format!("{stored_count} imported certificate(s)")
            },
        });
    }

    let prefs = load_mobile_preferences();
    checks.push(DiagnosticCheck {
        label: tr(es, "Preferencias guardadas", "Persisted preferences").to_owned(),
        status: DiagnosticStatus::Ok,
        detail: format!(
            "AdES {} · LOTL {}{}",
            prefs.signing.default_level.as_str(),
            prefs.verification.lotl_territory,
            mobile::config::active_proxy(&prefs)
                .map(|p| format!(" · proxy {}", p.redacted_url()))
                .unwrap_or_default()
        ),
    });
    checks.push(DiagnosticCheck {
        label: tr(es, "Enlaces de portal afirma://", "afirma:// deep links").to_owned(),
        status: DiagnosticStatus::Ok,
        detail: tr(
            es,
            "Esquema afirma:// registrado en la aplicación móvil",
            "afirma:// URL scheme registered in the mobile app",
        )
        .to_owned(),
    });
    checks
}

#[component]
fn Diagnostics() -> Element {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let es = ui::use_spanish();
    let capabilities = if cfg!(target_os = "android") {
        ui::Capabilities::Android
    } else if cfg!(target_os = "ios") {
        ui::Capabilities::Ios
    } else {
        ui::Capabilities::ReviewOnly
    };
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let checks = {
        let mut list = use_signal(Vec::<DiagnosticCheck>::new);
        use_effect(move || {
            let lang_es = es;
            spawn(async move {
                let res = tokio::task::spawn_blocking(move || collect_mobile_diagnostics(lang_es))
                    .await
                    .unwrap_or_default();
                list.set(res);
            });
        });
        list()
    };
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let checks = Vec::new();
    rsx! { ui::Diagnostics { capabilities, checks } }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
#[component]
fn BrowserSigningRedirect() -> Element {
    let navigator = use_navigator();
    use_future(move || async move {
        browser_signing::wait_for_pending().await;
        let _ = navigator.replace(Route::Home {});
    });
    VNode::empty()
}

#[component]
fn Verify() -> Element {
    rsx! {
        ui::VerificationPage {
            on_pick: verification_pick,
            on_save_report: verification_save_report,
            on_check_trust: verification_check_trust,
            on_sync_lotl: verification_sync_lotl,
            on_upgrade_ltv: verification_upgrade_ltv,
            on_probe_qwac: verification_probe_qwac,
        }
    }
}

fn verification_pick(limit: usize) -> ui::DocumentPicker {
    Box::pin(async move {
        #[cfg(target_os = "android")]
        {
            use android::signing::{Action, Activity, Failure, Reply};
            match Activity::current()
                .ok_or(())?
                .request(Action::Open { limit })
                .await
            {
                Ok(Reply::Document(file)) => {
                    Ok(Some(ui::SelectedDocument::new(file.name, file.bytes)))
                }
                Err(Failure::Cancelled) => Ok(None),
                _ => Err(()),
            }
        }
        #[cfg(target_os = "ios")]
        {
            use mobile::ios::documents::{self, PickerError};
            match documents::open(limit).await {
                Ok(mut file) => Ok(Some(ui::SelectedDocument::new(
                    file.name,
                    std::mem::take(&mut *file.bytes),
                ))),
                Err(PickerError::Cancelled) => Ok(None),
                _ => Err(()),
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let _ = limit;
            Err(())
        }
    })
}

fn verification_save_report(report: ui::VerificationReportFile) -> ui::ReportSaveResult {
    Box::pin(async move {
        #[cfg(target_os = "android")]
        {
            use android::signing::{Action, Activity, Failure, Reply};
            let Some(activity) = Activity::current() else {
                return ui::ReportSaveOutcome::Failed;
            };
            let mime = match report.extension.as_str() {
                "json" => "application/json",
                "xml" => "application/xml",
                "md" => "text/markdown",
                _ => "application/octet-stream",
            };
            match activity
                .request(Action::Export {
                    filename: &report.filename,
                    mime,
                    bytes: &report.bytes,
                })
                .await
            {
                Ok(Reply::Exported(_)) => ui::ReportSaveOutcome::Saved,
                Err(Failure::Cancelled) => ui::ReportSaveOutcome::Cancelled,
                _ => ui::ReportSaveOutcome::Failed,
            }
        }
        #[cfg(target_os = "ios")]
        {
            use mobile::ios::documents::{self, PickerError};
            match documents::export_named(&report.filename, report.bytes).await {
                Ok(()) => ui::ReportSaveOutcome::Saved,
                Err(PickerError::Cancelled) => ui::ReportSaveOutcome::Cancelled,
                Err(_) => ui::ReportSaveOutcome::Failed,
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let _ = report;
            ui::ReportSaveOutcome::Failed
        }
    })
}

fn verification_check_trust(req: ui::TrustCheckRequest) -> ui::TrustCheckResult {
    Box::pin(async move {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let picked = match verification_pick(16 * 1024 * 1024).await {
                Ok(Some(doc)) => doc,
                Ok(None) => return ui::TrustCheckOutcome::Cancelled,
                Err(()) => return ui::TrustCheckOutcome::Failed,
            };
            let Ok((anchors, tsls)) = mobile::verify::load_trust_anchors_and_tsls(picked.bytes())
            else {
                return ui::TrustCheckOutcome::Failed;
            };
            let prefs = load_mobile_preferences();
            let proxy = mobile::config::active_proxy(&prefs);
            let mut policy = req
                .policy_xml
                .as_deref()
                .and_then(|raw| firmica_core::verification::parse_validation_policy_xml(raw).ok())
                .map(|p| p.policy)
                .unwrap_or_default();
            policy.trust_anchors = anchors.clone().into();
            policy.trusted_lists = tsls;
            policy.validation_model = req.validation_model;
            policy.crypto_policy.allow_ml_dsa = prefs.eidas2.allow_pqc_algorithms;
            policy.crypto_policy.allow_slh_dsa = prefs.eidas2.allow_pqc_algorithms;
            let (verification, etsi_report) = mobile::verify::check_document_trust(
                req.document_bytes,
                req.original_bytes,
                anchors,
                policy,
                req.fetch_online_revocation,
                prefs.verification.auto_aia_fetch,
                proxy,
            )
            .await;
            ui::TrustCheckOutcome::Updated {
                verification,
                etsi_report,
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let _ = req;
            ui::TrustCheckOutcome::Failed
        }
    })
}

fn verification_sync_lotl(req: ui::LotlSyncRequest) -> ui::TrustCheckResult {
    Box::pin(async move {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            use firmica_transport::tsl::{
                validate_tsl_url, TslDiskCache, TslFetchOptions, EU_LOTL_URL,
            };
            let picked = match verification_pick(16 * 1024 * 1024).await {
                Ok(Some(doc)) => doc,
                Ok(None) => return ui::TrustCheckOutcome::Cancelled,
                Err(()) => return ui::TrustCheckOutcome::Failed,
            };
            let Ok(oj_signers) = mobile::verify::load_trust_anchors(picked.bytes()) else {
                return ui::TrustCheckOutcome::Failed;
            };
            let Ok(lotl_url) = validate_tsl_url(EU_LOTL_URL, false) else {
                return ui::TrustCheckOutcome::Failed;
            };
            let prefs = load_mobile_preferences();
            let proxy = mobile::config::active_proxy(&prefs);
            let Some(base_dir) = mobile_storage_dir() else {
                return ui::TrustCheckOutcome::Failed;
            };
            let cache = TslDiskCache::new(mobile::config::tsl_cache_dir(&base_dir));
            let fetch_opts = TslFetchOptions {
                allow_http: true,
                proxy: proxy.clone(),
                verification_policy: firmica_core::verification::TslVerificationPolicy::default(),
            };
            let now = std::time::SystemTime::now();
            let Ok((_, ms_tsl)) = cache
                .load_or_fetch_member_state_via_lotl(
                    &lotl_url,
                    &oj_signers,
                    &req.territory,
                    now,
                    &fetch_opts,
                )
                .await
            else {
                return ui::TrustCheckOutcome::Failed;
            };
            let anchors = ms_tsl.anchors.clone();
            let mut policy = req
                .policy_xml
                .as_deref()
                .and_then(|raw| firmica_core::verification::parse_validation_policy_xml(raw).ok())
                .map(|p| p.policy)
                .unwrap_or_default();
            policy.trust_anchors = anchors.clone().into();
            policy.trusted_lists = vec![ms_tsl];
            policy.validation_model = req.validation_model;
            let (verification, etsi_report) = mobile::verify::check_document_trust(
                req.document_bytes,
                req.original_bytes,
                anchors,
                policy,
                req.fetch_online_revocation,
                prefs.verification.auto_aia_fetch,
                proxy,
            )
            .await;
            ui::TrustCheckOutcome::Updated {
                verification,
                etsi_report,
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let _ = req;
            ui::TrustCheckOutcome::Failed
        }
    })
}

fn verification_upgrade_ltv(req: ui::LtvUpgradeRequest) -> ui::LtvUpgradeResult {
    Box::pin(async move {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let anchors = if req.fetch_online_revocation {
                match verification_pick(16 * 1024 * 1024).await {
                    Ok(Some(doc)) => match mobile::verify::load_trust_anchors(doc.bytes()) {
                        Ok(a) => a,
                        Err(_) => return ui::LtvUpgradeOutcome::Failed,
                    },
                    Ok(None) => return ui::LtvUpgradeOutcome::Cancelled,
                    Err(()) => return ui::LtvUpgradeOutcome::Failed,
                }
            } else {
                Vec::new()
            };
            let prefs = load_mobile_preferences();
            let proxy = mobile::config::active_proxy(&prefs);
            let tsa_url = if req.include_timestamp {
                let Some(url) = mobile::config::active_tsa_url(&prefs) else {
                    return ui::LtvUpgradeOutcome::Failed;
                };
                Some(url)
            } else {
                None
            };
            let Ok(upgraded) = mobile::verify::upgrade_document_ltv(
                req.document_bytes,
                req.original_bytes,
                anchors,
                req.fetch_online_revocation,
                tsa_url,
                firmica_signing::DigestAlgorithm::Sha256,
                proxy,
            )
            .await
            else {
                return ui::LtvUpgradeOutcome::Failed;
            };
            let ext = req
                .filename
                .rsplit_once('.')
                .map(|(_, e)| e)
                .unwrap_or("bin");
            let stem = req
                .filename
                .rsplit_once('.')
                .map(|(s, _)| s)
                .unwrap_or(&req.filename);
            let out_name = format!("{stem}-ltv.{ext}");
            match verification_save_report(ui::VerificationReportFile {
                filename: out_name.clone(),
                extension: ext.to_owned(),
                bytes: upgraded,
            })
            .await
            {
                ui::ReportSaveOutcome::Saved => ui::LtvUpgradeOutcome::Saved(out_name),
                ui::ReportSaveOutcome::Cancelled => ui::LtvUpgradeOutcome::Cancelled,
                ui::ReportSaveOutcome::DestinationExists => {
                    ui::LtvUpgradeOutcome::DestinationExists
                }
                ui::ReportSaveOutcome::Failed => ui::LtvUpgradeOutcome::Failed,
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let _ = req;
            ui::LtvUpgradeOutcome::Failed
        }
    })
}

fn verification_probe_qwac(req: ui::QwacProbeRequest) -> ui::QwacProbeResult {
    Box::pin(async move {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let prefs = load_mobile_preferences();
            let proxy = mobile::config::active_proxy(&prefs);
            match mobile::verify::probe_qwac(
                &req.website_url,
                req.trust_material.as_deref(),
                prefs.eidas2.qwac_require_revocation,
                proxy.as_ref(),
            )
            .await
            {
                Ok((report, binding_url)) => ui::QwacProbeOutcome::Probed {
                    report: Box::new(report),
                    binding_url,
                },
                Err(firmica_net::QwacFetchError::InvalidUrl) => ui::QwacProbeOutcome::InvalidUrl,
                Err(firmica_net::QwacFetchError::NonPublicAddress) => {
                    ui::QwacProbeOutcome::NonPublicAddress
                }
                Err(_) => ui::QwacProbeOutcome::Failed,
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let _ = req;
            ui::QwacProbeOutcome::Failed
        }
    })
}

#[component]
fn Settings() -> Element {
    let es = ui::use_spanish();
    let mut prefs = use_signal(load_mobile_preferences);
    let mut save_notice = use_signal(|| None::<Result<String, String>>);
    let current = prefs.read().clone();

    rsx! {
        main { class: "page settings-page",
            PageHeading { title: tr(es, "Ajustes", "Settings").to_owned() }
            PreferencesPanel {}
            ui::SavedDrawingSettings {}
            ui::SavedTemplatesSettings {}

            Card {
                h2 { {tr(es, "Firma, sellado de tiempo y red", "Signing, timestamping & network")} }
                label { class: "field-label",
                    {tr(es, "Nivel de firma por defecto (AdES)", "Default signature level (AdES)")}
                    select {
                        class: "dx-input",
                        value: current.signing.default_level.as_str(),
                        onchange: move |e: FormEvent| {
                            save_notice.set(None);
                            prefs.write().signing.default_level = match e.value().as_str() {
                                "b_t" => SignatureLevel::BaselineT,
                                "b_lt" => SignatureLevel::BaselineLt,
                                "b_lta" => SignatureLevel::BaselineLta,
                                _ => SignatureLevel::BaselineB,
                            };
                        },
                        option { value: "b_b", {tr(es, "Estándar (B-B)", "Standard (B-B)")} }
                        option { value: "b_t", {tr(es, "Con sello de tiempo (B-T)", "Timestamped (B-T)")} }
                        option { value: "b_lt", {tr(es, "Largo plazo (B-LT)", "Long-term (B-LT)")} }
                        option { value: "b_lta", {tr(es, "Archivado (B-LTA)", "Archival (B-LTA)")} }
                    }
                }
                CheckField {
                    checked: current.tsa.enabled,
                    on_change: move |checked: bool| {
                        save_notice.set(None);
                        prefs.write().tsa.enabled = checked;
                    },
                    {tr(es, "Activar sellado de tiempo RFC 3161 (TSA)", "Enable RFC 3161 timestamping (TSA)")}
                }
                label { class: "field-label",
                    {tr(es, "URL del servidor TSA (HTTPS público)", "TSA server URL (public HTTPS)")}
                    Input {
                        r#type: "url".to_owned(),
                        value: current.tsa.url.clone(),
                        placeholder: "https://tsa.example.org/tsr".to_owned(),
                        oninput: move |e: FormEvent| {
                            save_notice.set(None);
                            prefs.write().tsa.url = e.value();
                        },
                    }
                }
                CheckField {
                    checked: current.network.proxy.enabled,
                    on_change: move |checked: bool| {
                        save_notice.set(None);
                        prefs.write().network.proxy.enabled = checked;
                    },
                    {tr(es, "Usar proxy HTTP/HTTPS explícito", "Use explicit HTTP/HTTPS proxy")}
                }
                if current.network.proxy.enabled {
                    label { class: "field-label",
                        {tr(es, "URL del proxy", "Proxy URL")}
                        Input {
                            r#type: "url".to_owned(),
                            value: current.network.proxy.url.clone(),
                            placeholder: "http://proxy.example.org:8080".to_owned(),
                            oninput: move |e: FormEvent| {
                                save_notice.set(None);
                                prefs.write().network.proxy.url = e.value();
                            },
                        }
                    }
                }
                label { class: "field-label",
                    {tr(es, "País EU TSL por defecto (LOTL)", "Default EU TSL country (LOTL)")}
                    Input {
                        value: current.verification.lotl_territory.clone(),
                        maxlength: "2".to_owned(),
                        placeholder: "ES".to_owned(),
                        oninput: move |e: FormEvent| {
                            save_notice.set(None);
                            let code: String = e
                                .value()
                                .chars()
                                .filter(char::is_ascii_alphabetic)
                                .take(2)
                                .collect::<String>()
                                .to_ascii_uppercase();
                            prefs.write().verification.lotl_territory = code;
                        },
                    }
                }
                CheckField {
                    checked: current.verification.auto_aia_fetch,
                    on_change: move |checked: bool| {
                        save_notice.set(None);
                        prefs.write().verification.auto_aia_fetch = checked;
                    },
                    {tr(es, "Descargar certificados intermedios mediante AIA al comprobar confianza", "Fetch intermediate CA certificates via AIA during trust checks")}
                }
                if let Some(ref res) = *save_notice.read() {
                    match res {
                        Ok(msg) => rsx! { Alert { variant: AlertVariant::Success, "{msg}" } },
                        Err(err) => rsx! { Alert { variant: AlertVariant::Destructive, "{err}" } },
                    }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Primary,
                        onclick: move |_| {
                            let snapshot = prefs.read().clone();
                            match save_mobile_preferences(&snapshot) {
                                Ok(()) => save_notice.set(Some(Ok(
                                    tr(es, "Preferencias guardadas.", "Preferences saved.").to_owned(),
                                ))),
                                Err(err) => save_notice.set(Some(Err(err))),
                            }
                        },
                        {tr(es, "Guardar preferencias", "Save preferences")}
                    }
                    Button {
                        variant: ButtonVariant::Ghost,
                        onclick: move |_| {
                            let defaults = AppPreferences::default();
                            prefs.set(defaults.clone());
                            let _ = save_mobile_preferences(&defaults);
                            save_notice.set(Some(Ok(
                                tr(es, "Valores predeterminados restaurados.", "Defaults restored.").to_owned(),
                            )));
                        },
                        {tr(es, "Restaurar", "Reset")}
                    }
                }
            }

            Card { class: "settings-group",
                Link { class: "settings-row", to: Route::Diagnostics {},
                    Item {
                        label: tr(es, "Diagnóstico en tiempo real", "Live diagnostics").to_owned(),
                        description: tr(es, "Estado del NFC, biometría, certificados y afirma://", "NFC, biometrics, stored certificates, and afirma:// status").to_owned(),
                    }
                    AppIcon { icon: Icon::Next }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_intake_parses_before_enqueueing_and_bounds_pending_delivery() {
        assert!(!receive_invocation("https://example.invalid/"));
        assert!(!receive_invocation("afirma://sign?dat=%00"));
        assert!(!receive_invocation(&format!(
            "afirma://sign?dat={}",
            "x".repeat(firmica_protocol::MAX_URI_BYTES)
        )));
        for _ in 0..8 {
            assert!(receive_invocation("afirma://sign?ver=4&format=CAdES"));
        }
        assert!(!receive_invocation("afirma://save?ver=4"));
        let inbox = INBOX.get().unwrap();
        for _ in 0..8 {
            let incoming = inbox.receiver.try_recv().unwrap();
            assert_eq!(
                incoming.request.operation,
                firmica_protocol::Operation::Sign
            );
            assert!(incoming.reply.is_none());
        }
        assert!(inbox.receiver.try_recv().is_err());
    }
}
