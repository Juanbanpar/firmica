use dioxus::prelude::*;

use ui::{
    tr, use_sidebar, AppIcon, Icon, Item, PageHeading, PreferencesPanel, PreferencesRoot, Sidebar,
    SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupContent, SidebarGroupLabel,
    SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuItem, SidebarMenuLabel, SidebarProvider,
    SidebarTopbar,
};
use views::Home;

mod invocation;
#[cfg(target_os = "linux")]
mod linux_drop;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use desktop::{
    browser_trust, cert_import, cli, cli_eidas2, csc_config, csc_session, handler_status,
    local_tls, ltv, module_config, nss_config, signing, signing_config, tsa_config,
};
mod views;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
enum Route {
    #[layout(DesktopNavbar)]
    #[route("/")]
    Home {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/certificates")]
    PublicCertificates {},
    #[route("/verify")]
    Verify {},
    #[route("/settings")]
    Settings {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/settings/preferences")]
    SigningPreferences {},
    #[route("/diagnostics")]
    Diagnostics {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/browser")]
    BrowserSetup {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/pkcs11")]
    Pkcs11Setup {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/firefox")]
    NssSetup {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/tsa")]
    TsaSetup {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/csc")]
    CscSetup {},
}

fn main() {
    if let Err(error) = invocation::launch(App) {
        eprintln!("Firmica: {error}");
        std::process::exit(1);
    }
}

#[component]
fn App() -> Element {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    use_context_provider(views::SigningDrafts::new);
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    use_context_provider(views::CscSessionStore::new);
    #[cfg(target_os = "linux")]
    use_context_provider(linux_drop::install);
    let input = use_signal(|| None);
    use_context_provider(|| ui::VerificationInput(input));
    use_context_provider(invocation::inbox);
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    use_context_provider(invocation::browser_alerts);
    rsx! {
        ui::Stylesheet {}

        PreferencesRoot { Router::<Route> {} }
    }
}

#[component]
fn DesktopNavbar() -> Element {
    rsx! {
        SidebarProvider { class: "desktop-shell",
            DesktopSidebarLayout {}
        }
    }
}

#[component]
fn DesktopSidebarLayout() -> Element {
    let es = ui::use_spanish();
    let route = use_route::<Route>();
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let mut current_route = use_signal(|| route.clone());
    let sidebar = use_sidebar();
    use_effect(use_reactive((&route,), move |(current,)| {
        sidebar.close_mobile();
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        current_route.set(current);
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        let _ = current;
    }));
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    views::use_browser_dispatcher(current_route);

    let verifying = matches!(route, Route::Verify {});
    let signing = matches!(route, Route::Home {});
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let certificate_page = matches!(route, Route::PublicCertificates {});
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let certificate_page = false;
    let in_settings = !verifying && !signing && !certificate_page;

    let section_title = if signing {
        tr(es, "Firmar", "Sign")
    } else if verifying {
        tr(es, "Verificar", "Verify")
    } else if certificate_page {
        tr(es, "Certificados", "Certificates")
    } else {
        tr(es, "Ajustes", "Settings")
    };

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let certificates_item = rsx! {
        SidebarMenuItem {
            Link {
                class: "dx-sidebar-menu-button",
                to: Route::PublicCertificates {},
                aria_current: certificate_page.then_some("page"),
                "data-active": if certificate_page { "true" } else { "false" },
                title: tr(es, "Certificados", "Certificates"),
                SidebarMenuLabel { icon: Icon::Certificate, label: tr(es, "Certificados", "Certificates").to_owned() }
            }
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let certificates_item = VNode::empty();

    rsx! {
        Sidebar {
            SidebarHeader {
                div { class: "app-brand",
                    span { class: "brand-mark", AppIcon { icon: Icon::Sign } }
                    span { class: "app-brand-name", "Firmica" }
                }
            }
            SidebarContent {
                SidebarGroup {
                    SidebarGroupLabel { {tr(es, "Documentos", "Documents")} }
                    SidebarGroupContent {
                        SidebarMenu {
                            SidebarMenuItem {
                                Link {
                                    class: "dx-sidebar-menu-button",
                                    to: Route::Home {},
                                    aria_current: signing.then_some("page"),
                                    "data-active": if signing { "true" } else { "false" },
                                    title: tr(es, "Firmar", "Sign"),
                                    SidebarMenuLabel { icon: Icon::Sign, label: tr(es, "Firmar", "Sign").to_owned() }
                                }
                            }
                            SidebarMenuItem {
                                Link {
                                    class: "dx-sidebar-menu-button",
                                    to: Route::Verify {},
                                    aria_current: verifying.then_some("page"),
                                    "data-active": if verifying { "true" } else { "false" },
                                    title: tr(es, "Verificar", "Verify"),
                                    SidebarMenuLabel { icon: Icon::Verify, label: tr(es, "Verificar", "Verify").to_owned() }
                                }
                            }
                            {certificates_item}
                        }
                    }
                }
            }
            SidebarFooter {
                SidebarMenu {
                    SidebarMenuItem {
                        Link {
                            class: "dx-sidebar-menu-button",
                            to: Route::Settings {},
                            aria_current: in_settings.then_some("page"),
                            "data-active": if in_settings { "true" } else { "false" },
                            title: tr(es, "Ajustes", "Settings"),
                            SidebarMenuLabel { icon: Icon::Settings, label: tr(es, "Ajustes", "Settings").to_owned() }
                        }
                    }
                }
            }
        }
        SidebarInset {
            SidebarTopbar { title: section_title.to_owned() }
            div { class: "app-content", Outlet::<Route> {} }
        }
    }
}

#[component]
fn Verify() -> Element {
    #[cfg(target_os = "linux")]
    let native_drop = {
        let mut paths = use_signal(|| None::<Vec<std::path::PathBuf>>);
        linux_drop::use_file_drop(
            "verify-drop-zone",
            EventHandler::new(move |dropped: Vec<_>| {
                if !dropped.is_empty() {
                    paths.set(Some(dropped));
                }
            }),
        );
        Some(paths)
    };
    #[cfg(not(target_os = "linux"))]
    let native_drop = None;
    rsx! {
        ui::VerificationPage {
            on_pick: verification_pick,
            on_pick_many: verification_pick_many,
            on_drop_file: verification_read_path,
            native_drop,
            on_save_report: verification_save_report,
            on_check_trust: verification_check_trust,
            on_sync_lotl: verification_sync_lotl,
            on_upgrade_ltv: verification_upgrade_ltv,
            on_probe_qwac: verification_probe_qwac,
        }
    }
}

fn verification_read_path((path, limit): (std::path::PathBuf, usize)) -> ui::DocumentPicker {
    Box::pin(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            use secrecy::ExposeSecretMut;
            let name = path.file_name().ok_or(())?.to_string_lossy().into_owned();
            let bytes = tokio::task::spawn_blocking(move || {
                let mut bytes = signing::read_bounded(&path, limit).map_err(|_| ())?;
                Ok(std::mem::take(bytes.expose_secret_mut()))
            })
            .await
            .map_err(|_| ())??;
            Ok(Some(ui::SelectedDocument::new(name, bytes)))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (path, limit);
            Err(())
        }
    })
}

fn verification_pick(limit: usize) -> ui::DocumentPicker {
    Box::pin(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let Some(file) = views::file_dialog().pick_file().await else {
                return Ok(None);
            };
            verification_read_path((file.path().to_owned(), limit)).await
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = limit;
            Err(())
        }
    })
}

fn verification_pick_many(limit: usize) -> ui::MultiDocumentPicker {
    Box::pin(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let Some(files) = views::file_dialog().pick_files().await else {
                return Ok(Vec::new());
            };
            let mut loaded = Vec::new();
            let mut failed = false;
            for file in files.into_iter().take(20) {
                match verification_read_path((file.path().to_owned(), limit)).await {
                    Ok(Some(doc)) => loaded.push(doc),
                    Ok(None) => (),
                    Err(()) => failed = true,
                }
            }
            if loaded.is_empty() && failed {
                Err(())
            } else {
                Ok(loaded)
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = limit;
            Err(())
        }
    })
}

fn verification_save_report(report: ui::VerificationReportFile) -> ui::ReportSaveResult {
    Box::pin(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let ui::VerificationReportFile {
                filename,
                extension,
                bytes,
            } = report;
            let Some(file) = views::file_dialog()
                .set_file_name(filename)
                .add_filter(extension.to_uppercase(), &[extension.as_str()])
                .save_file()
                .await
            else {
                return ui::ReportSaveOutcome::Cancelled;
            };
            let path = file.path().to_owned();
            tokio::task::spawn_blocking(move || {
                let cancelled = std::sync::atomic::AtomicBool::new(false);
                match signing::save_private_file(&path, &bytes, &cancelled) {
                    Ok(()) => ui::ReportSaveOutcome::Saved,
                    Err(signing::Error::DestinationExists) => {
                        ui::ReportSaveOutcome::DestinationExists
                    }
                    Err(_) => ui::ReportSaveOutcome::Failed,
                }
            })
            .await
            .unwrap_or(ui::ReportSaveOutcome::Failed)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = report;
            ui::ReportSaveOutcome::Failed
        }
    })
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn load_persisted_trust_material(
    paths: &[String],
) -> (
    Vec<firmica_core::verification::TrustAnchor>,
    Vec<firmica_core::verification::TrustedListSummary>,
) {
    use secrecy::ExposeSecretMut;
    let mut anchors = Vec::new();
    let mut tsls = Vec::new();
    for raw_path in paths {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = std::path::Path::new(trimmed);
        if let Ok(mut secret) = signing::read_bounded(path, 16 * 1024 * 1024) {
            let bytes = std::mem::take(secret.expose_secret_mut());
            if let Ok((a, t)) = ltv::load_trust_anchors_and_tsls(&bytes) {
                anchors.extend(a);
                tsls.extend(t);
            }
        }
    }
    (anchors, tsls)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn apply_eidas2_policy_overrides(
    policy: &mut firmica_core::verification::EtsiValidationPolicy,
    cfg: &signing_config::SigningConfig,
) {
    use secrecy::ExposeSecretMut;
    let suite_path = cfg.eidas2.crypto_suite_path.trim();
    if !suite_path.is_empty() {
        if let Ok(mut secret) =
            signing::read_bounded(std::path::Path::new(suite_path), 4 * 1024 * 1024)
        {
            let bytes = std::mem::take(secret.expose_secret_mut());
            let parsed = firmica_core::verification::parse_crypto_suite_xml(&bytes)
                .or_else(|_| firmica_core::verification::parse_crypto_suite_json(&bytes));
            if let Ok(catalog) = parsed {
                policy.crypto_policy = catalog.to_crypto_policy();
            }
        }
    }
    policy.crypto_policy.allow_ml_dsa = cfg.eidas2.allow_pqc_algorithms;
    policy.crypto_policy.allow_slh_dsa = cfg.eidas2.allow_pqc_algorithms;
}

fn verification_check_trust(req: ui::TrustCheckRequest) -> ui::TrustCheckResult {
    Box::pin(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            use secrecy::ExposeSecretMut;
            let cfg = signing_config::load().unwrap_or_default();
            let (anchors, trusted_lists) = if !cfg.verification.trusted_anchor_paths.is_empty() {
                let paths = cfg.verification.trusted_anchor_paths.clone();
                let loaded =
                    tokio::task::spawn_blocking(move || load_persisted_trust_material(&paths))
                        .await
                        .unwrap_or_default();
                if !loaded.0.is_empty() || !loaded.1.is_empty() {
                    loaded
                } else {
                    let Some(file) = views::file_dialog()
                        .add_filter("CA / Trusted List", &["pem", "crt", "cer", "der", "xml"])
                        .pick_file()
                        .await
                    else {
                        return ui::TrustCheckOutcome::Cancelled;
                    };
                    let path = file.path().to_owned();
                    let raw = match tokio::task::spawn_blocking(move || {
                        let mut secret =
                            signing::read_bounded(&path, 16 * 1024 * 1024).map_err(|_| ())?;
                        Ok::<Vec<u8>, ()>(std::mem::take(secret.expose_secret_mut()))
                    })
                    .await
                    {
                        Ok(Ok(bytes)) => bytes,
                        _ => return ui::TrustCheckOutcome::Failed,
                    };
                    let Ok(parsed) = ltv::load_trust_anchors_and_tsls(&raw) else {
                        return ui::TrustCheckOutcome::Failed;
                    };
                    parsed
                }
            } else {
                let Some(file) = views::file_dialog()
                    .add_filter("CA / Trusted List", &["pem", "crt", "cer", "der", "xml"])
                    .pick_file()
                    .await
                else {
                    return ui::TrustCheckOutcome::Cancelled;
                };
                let path = file.path().to_owned();
                let raw = match tokio::task::spawn_blocking(move || {
                    let mut secret =
                        signing::read_bounded(&path, 16 * 1024 * 1024).map_err(|_| ())?;
                    Ok::<Vec<u8>, ()>(std::mem::take(secret.expose_secret_mut()))
                })
                .await
                {
                    Ok(Ok(bytes)) => bytes,
                    _ => return ui::TrustCheckOutcome::Failed,
                };
                let Ok(parsed) = ltv::load_trust_anchors_and_tsls(&raw) else {
                    return ui::TrustCheckOutcome::Failed;
                };
                parsed
            };

            let proxy = cfg.active_proxy();
            let auto_aia = cfg.verification.auto_aia_fetch;
            let cfg_for_policy = cfg.clone();
            let mut policy = req
                .policy_xml
                .as_deref()
                .and_then(|raw| firmica_core::verification::parse_validation_policy_xml(raw).ok())
                .map(|p| p.policy)
                .unwrap_or_default();
            policy = tokio::task::spawn_blocking(move || {
                apply_eidas2_policy_overrides(&mut policy, &cfg_for_policy);
                policy
            })
            .await
            .unwrap_or_default();
            policy.trust_anchors = anchors.into();
            policy.trusted_lists = trusted_lists;
            policy.validation_model = req.validation_model;
            let (verification, etsi_report) = ltv::check_document_trust_with_policy_and_er(
                req.document_bytes,
                req.original_bytes,
                &[],
                Vec::new(),
                policy,
                req.fetch_online_revocation,
                auto_aia,
                proxy,
            )
            .await;
            ui::TrustCheckOutcome::Updated {
                verification,
                etsi_report,
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = req;
            ui::TrustCheckOutcome::Failed
        }
    })
}

fn verification_sync_lotl(req: ui::LotlSyncRequest) -> ui::TrustCheckResult {
    Box::pin(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            use firmica_transport::tsl::{
                resolve_lotl_pivot_chain, validate_tsl_url, TslDiskCache, TslFetchOptions,
                EU_LOTL_URL,
            };
            use secrecy::ExposeSecretMut;
            let cfg = signing_config::load().unwrap_or_default();
            let chosen_paths: Vec<std::path::PathBuf> =
                if !cfg.verification.lotl_signer_paths.is_empty() {
                    cfg.verification
                        .lotl_signer_paths
                        .iter()
                        .map(std::path::PathBuf::from)
                        .collect()
                } else {
                    let Some(files) = views::file_dialog()
                        .add_filter(
                            "EU OJ LOTL Signer Cert & Optional Pivot XMLs",
                            &["pem", "crt", "cer", "der", "xml"],
                        )
                        .pick_files()
                        .await
                    else {
                        return ui::TrustCheckOutcome::Cancelled;
                    };
                    if files.is_empty() {
                        return ui::TrustCheckOutcome::Cancelled;
                    }
                    files.into_iter().map(|f| f.path().to_owned()).collect()
                };

            let mut oj_signers = Vec::new();
            let mut pivot_blobs = Vec::new();
            for path in chosen_paths {
                let is_xml = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("xml"));
                let raw = match tokio::task::spawn_blocking(move || {
                    let mut secret =
                        signing::read_bounded(&path, 16 * 1024 * 1024).map_err(|_| ())?;
                    Ok::<Vec<u8>, ()>(std::mem::take(secret.expose_secret_mut()))
                })
                .await
                {
                    Ok(Ok(bytes)) => bytes,
                    _ => return ui::TrustCheckOutcome::Failed,
                };
                if is_xml {
                    pivot_blobs.push(raw);
                } else if let Ok(certs) = ltv::load_trust_anchors(&raw) {
                    oj_signers.extend(certs);
                } else {
                    return ui::TrustCheckOutcome::Failed;
                }
            }
            if oj_signers.is_empty() {
                return ui::TrustCheckOutcome::Failed;
            }
            let now = std::time::SystemTime::now();
            let active_signers = if pivot_blobs.is_empty() {
                oj_signers
            } else {
                let pivot_slices: Vec<&[u8]> = pivot_blobs.iter().map(Vec::as_slice).collect();
                let Ok(rotated) = resolve_lotl_pivot_chain(&oj_signers, &pivot_slices, now) else {
                    return ui::TrustCheckOutcome::Failed;
                };
                rotated
            };
            let Ok(lotl_url) = validate_tsl_url(EU_LOTL_URL, false) else {
                return ui::TrustCheckOutcome::Failed;
            };
            let proxy = cfg.active_proxy();
            let auto_aia = cfg.verification.auto_aia_fetch;
            let fetch_opts = TslFetchOptions {
                allow_http: true,
                proxy: proxy.clone(),
                verification_policy: firmica_core::verification::TslVerificationPolicy::default(),
            };
            let Ok(cache_dir) = local_tls::default_tsl_cache_dir() else {
                return ui::TrustCheckOutcome::Failed;
            };
            let cache = TslDiskCache::new(cache_dir);
            let Ok((_, ms_tsl)) = cache
                .load_or_fetch_member_state_via_lotl(
                    &lotl_url,
                    &active_signers,
                    &req.territory,
                    now,
                    &fetch_opts,
                )
                .await
            else {
                return ui::TrustCheckOutcome::Failed;
            };
            let mut policy = req
                .policy_xml
                .as_deref()
                .and_then(|raw| firmica_core::verification::parse_validation_policy_xml(raw).ok())
                .map(|p| p.policy)
                .unwrap_or_default();
            let cfg_for_policy = cfg.clone();
            policy = tokio::task::spawn_blocking(move || {
                apply_eidas2_policy_overrides(&mut policy, &cfg_for_policy);
                policy
            })
            .await
            .unwrap_or_default();
            policy.trusted_lists = vec![ms_tsl];
            policy.validation_model = req.validation_model;
            let (verification, etsi_report) = ltv::check_document_trust_with_policy_and_er(
                req.document_bytes,
                req.original_bytes,
                &[],
                Vec::new(),
                policy,
                req.fetch_online_revocation,
                auto_aia,
                proxy,
            )
            .await;
            ui::TrustCheckOutcome::Updated {
                verification,
                etsi_report,
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = req;
            ui::TrustCheckOutcome::Failed
        }
    })
}

fn verification_probe_qwac(req: ui::QwacProbeRequest) -> ui::QwacProbeResult {
    Box::pin(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let cfg = signing_config::load().unwrap_or_default();
            let proxy = cfg.active_proxy();
            let Ok(client) = firmica_net::NetClient::for_proxy(proxy) else {
                return ui::QwacProbeOutcome::Failed;
            };
            let probe = match client.probe_website_qwac(&req.website_url).await {
                Ok(p) => p,
                Err(firmica_net::QwacFetchError::InvalidUrl) => {
                    return ui::QwacProbeOutcome::InvalidUrl;
                }
                Err(firmica_net::QwacFetchError::NonPublicAddress) => {
                    return ui::QwacProbeOutcome::NonPublicAddress;
                }
                Err(_) => return ui::QwacProbeOutcome::Failed,
            };
            let mut policy = firmica_core::verification::EtsiValidationPolicy {
                require_revocation_check: cfg.eidas2.qwac_require_revocation,
                ..firmica_core::verification::EtsiValidationPolicy::default()
            };
            let cfg_for_policy = cfg.clone();
            policy = tokio::task::spawn_blocking(move || {
                apply_eidas2_policy_overrides(&mut policy, &cfg_for_policy);
                policy
            })
            .await
            .unwrap_or_default();
            if let Some(ref raw_trust) = req.trust_material {
                if let Ok((anchors, tsls)) = ltv::load_trust_anchors_and_tsls(raw_trust) {
                    policy.trust_anchors = anchors.into();
                    policy.trusted_lists = tsls;
                }
            } else if !cfg.verification.trusted_anchor_paths.is_empty() {
                let paths = cfg.verification.trusted_anchor_paths.clone();
                let (anchors, tsls) =
                    tokio::task::spawn_blocking(move || load_persisted_trust_material(&paths))
                        .await
                        .unwrap_or_default();
                policy.trust_anchors = anchors.into();
                policy.trusted_lists = tsls;
            }
            let input = firmica_core::verification::QwacValidationInput {
                website_url: Some(probe.website_url),
                tls_cert_chain_der: probe.tls_cert_chain_der,
                tls_binding_jws: probe.tls_binding_jws,
                tls_binding_url: probe.tls_binding_url.clone(),
                ..firmica_core::verification::QwacValidationInput::default()
            };
            let report = firmica_core::verification::validate_qwac(&input, &policy);
            ui::QwacProbeOutcome::Probed {
                report: Box::new(report),
                binding_url: probe.tls_binding_url,
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = req;
            ui::QwacProbeOutcome::Failed
        }
    })
}

fn verification_upgrade_ltv(req: ui::LtvUpgradeRequest) -> ui::LtvUpgradeResult {
    Box::pin(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            use secrecy::ExposeSecretMut;
            let cfg = signing_config::load().unwrap_or_default();
            // Optional CA / TSL anchor file (persisted first, falling back to file dialog).
            let anchors = if req.fetch_online_revocation {
                let persisted = if !cfg.verification.trusted_anchor_paths.is_empty() {
                    let paths = cfg.verification.trusted_anchor_paths.clone();
                    tokio::task::spawn_blocking(move || {
                        let (mut a, t) = load_persisted_trust_material(&paths);
                        a.extend(t.into_iter().flat_map(|tsl| tsl.anchors));
                        a
                    })
                    .await
                    .unwrap_or_default()
                } else {
                    Vec::new()
                };
                if !persisted.is_empty() {
                    persisted
                } else {
                    let Some(file) = views::file_dialog()
                        .add_filter("CA / Trusted List", &["pem", "crt", "cer", "der", "xml"])
                        .pick_file()
                        .await
                    else {
                        return ui::LtvUpgradeOutcome::Cancelled;
                    };
                    let path = file.path().to_owned();
                    let raw = match tokio::task::spawn_blocking(move || {
                        let mut secret =
                            signing::read_bounded(&path, 16 * 1024 * 1024).map_err(|_| ())?;
                        Ok::<Vec<u8>, ()>(std::mem::take(secret.expose_secret_mut()))
                    })
                    .await
                    {
                        Ok(Ok(bytes)) => bytes,
                        _ => return ui::LtvUpgradeOutcome::Failed,
                    };
                    match ltv::load_trust_anchors(&raw) {
                        Ok(a) => a,
                        Err(_) => return ui::LtvUpgradeOutcome::Failed,
                    }
                }
            } else {
                Vec::new()
            };

            let proxy = cfg.active_proxy();
            let tsa_digest = cfg.crypto_agility_policy().tsa_digest;
            let tsa_url = if req.include_timestamp {
                let from_cfg = cfg.active_tsa_url().map(str::to_owned);
                let url = from_cfg.or_else(|| {
                    tsa_config::load()
                        .ok()
                        .and_then(|t| t.active_url().map(str::to_owned))
                });
                let Some(url) = url else {
                    return ui::LtvUpgradeOutcome::Failed;
                };
                Some(url)
            } else {
                None
            };

            let Ok(upgraded) = ltv::upgrade_document_ltv(
                req.document_bytes,
                req.original_bytes,
                anchors,
                req.fetch_online_revocation,
                tsa_url,
                tsa_digest,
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
            let default_name = format!("{stem}-ltv.{ext}");

            let Some(dest) = views::file_dialog()
                .set_file_name(&default_name)
                .save_file()
                .await
            else {
                return ui::LtvUpgradeOutcome::Cancelled;
            };
            let dest_path = dest.path().to_owned();
            let display = dest_path.display().to_string();
            tokio::task::spawn_blocking(move || {
                let cancelled = std::sync::atomic::AtomicBool::new(false);
                match signing::save_private_file(&dest_path, &upgraded, &cancelled) {
                    Ok(()) => ui::LtvUpgradeOutcome::Saved(display),
                    Err(signing::Error::DestinationExists) => {
                        ui::LtvUpgradeOutcome::DestinationExists
                    }
                    Err(_) => ui::LtvUpgradeOutcome::Failed,
                }
            })
            .await
            .unwrap_or(ui::LtvUpgradeOutcome::Failed)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = req;
            ui::LtvUpgradeOutcome::Failed
        }
    })
}

#[component]
fn Settings() -> Element {
    let es = ui::use_spanish();
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let desktop_sections = rsx! {
        ui::Card { class: "settings-group",
            h3 { {tr(es, "1. Firma, formatos y salidas", "1. Signing, formats & output")} }
            Link { class: "settings-row", to: Route::SigningPreferences {},
                Item {
                    label: tr(es, "Preferencias de firma, confianza y config.toml", "Signing, trust & config.toml preferences").to_owned(),
                    description: tr(
                        es,
                        "Nivel AdES (B-B/B-T/B-LT/B-LTA), nombres de salida, formatos, políticas, almacén CA/TSL, proxy y eIDAS 2.0",
                        "AdES level (B-B/B-T/B-LT/B-LTA), output naming, formats, policies, CA/TSL trust store, proxy, and eIDAS 2.0",
                    ).to_owned(),
                }
                AppIcon { icon: Icon::Next }
            }
        }
        ui::Card { class: "settings-group",
            h3 { {tr(es, "2. Certificados, tarjetas y firma en la nube", "2. Certificates, smart cards & cloud QES")} }
            Link { class: "settings-row", to: Route::PublicCertificates {},
                Item {
                    label: tr(es, "Mis certificados e importación (.p12 / .pfx)", "My certificates & .p12 / .pfx import").to_owned(),
                    description: tr(
                        es,
                        "Inspecciona certificados instalados e importa archivos PKCS#12 al almacén del sistema",
                        "Inspect installed certificates and import PKCS#12 files into your system store",
                    ).to_owned(),
                }
                AppIcon { icon: Icon::Next }
            }
            Link { class: "settings-row", to: Route::Pkcs11Setup {},
                Item {
                    label: tr(es, "Tarjetas inteligentes y módulos PKCS#11", "Smart cards & PKCS#11 modules").to_owned(),
                    description: tr(
                        es,
                        "Autoriza controladores PKCS#11 adicionales (el DNIe directo por PC/SC funciona sin OpenSC)",
                        "Authorize additional PKCS#11 drivers (Direct PC/SC DNIe works without OpenSC)",
                    ).to_owned(),
                }
                AppIcon { icon: Icon::Next }
            }
            Link { class: "settings-row", to: Route::NssSetup {},
                Item {
                    label: tr(es, "Perfil de Firefox / Mozilla NSS", "Firefox / Mozilla NSS profile").to_owned(),
                }
                AppIcon { icon: Icon::Next }
            }
            Link { class: "settings-row", to: Route::CscSetup {},
                Item {
                    label: tr(es, "Firma cualificada remota (CSC API v2)", "Remote QES signing (CSC API v2)").to_owned(),
                    description: tr(
                        es,
                        "Proveedores QTSP/RSSP remotos con OAuth 2.0 PKCE, PAR y SCAL2",
                        "Remote QTSP/RSSP providers with OAuth 2.0 PKCE, PAR, and SCAL2",
                    ).to_owned(),
                }
                AppIcon { icon: Icon::Next }
            }
        }
        ui::Card { class: "settings-group",
            h3 { {tr(es, "3. Portales web y navegadores", "3. Browser portals")} }
            Link { class: "settings-row", to: Route::BrowserSetup {},
                Item {
                    label: tr(es, "Firma desde el navegador (AutoFirma / afirma://)", "Browser signing (AutoFirma / afirma://)").to_owned(),
                    description: tr(
                        es,
                        "Certificado TLS local, confianza en navegadores, enlaces afirma:// y sitios autorizados",
                        "Local TLS certificate, browser trust, afirma:// handler, and allowed websites",
                    ).to_owned(),
                }
                AppIcon { icon: Icon::Next }
            }
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let desktop_sections = VNode::empty();

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let tsa_row = rsx! {
        Link { class: "settings-row", to: Route::TsaSetup {},
            Item {
                label: tr(es, "Sellado de tiempo (TSA) y sellado de PDF", "Timestamping (TSA) & PDF timestamp").to_owned(),
                description: tr(
                    es,
                    "Configura el servidor RFC 3161 HTTPS o sella un PDF sin certificado personal",
                    "Configure your HTTPS RFC 3161 server or apply a standalone PDF document timestamp",
                ).to_owned(),
            }
            AppIcon { icon: Icon::Next }
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let tsa_row = VNode::empty();

    rsx! {
        main { class: "page settings-page",
            PageHeading {
                title: tr(es, "Ajustes", "Settings").to_owned(),
                subtitle: tr(
                    es,
                    "Personaliza el idioma, el aspecto, los valores por defecto al firmar y la conexión con navegadores y tarjetas.",
                    "Customize language, appearance, signing defaults, and browser or smart card connections.",
                ).to_owned(),
            }
            PreferencesPanel {}
            ui::SavedDrawingSettings {}
            ui::SavedTemplatesSettings {}
            {desktop_sections}
            ui::Card { class: "settings-group",
                h3 { {tr(es, "4. Sellado de tiempo y diagnóstico", "4. Timestamping & diagnostics")} }
                {tsa_row}
                Link { class: "settings-row", to: Route::Diagnostics {},
                    Item {
                        label: tr(es, "Diagnóstico en tiempo real", "Live diagnostics").to_owned(),
                        description: tr(
                            es,
                            "Comprueba el componente de claves, lectores PC/SC, confianza del navegador y config.toml",
                            "Check the key worker, PC/SC readers, browser trust, TSL cache, and config.toml",
                        ).to_owned(),
                    }
                    AppIcon { icon: Icon::Next }
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn collect_desktop_diagnostics(es: bool) -> Vec<ui::DiagnosticCheck> {
    use ui::{DiagnosticCheck, DiagnosticStatus};
    let mut checks = Vec::new();

    // 1. Key worker binary
    match signing::packaged_worker() {
        Ok(path) => checks.push(DiagnosticCheck {
            label: tr(es, "Proceso aislado de claves (firmica-key-worker)", "Isolated key worker (firmica-key-worker)").to_owned(),
            status: DiagnosticStatus::Ok,
            detail: path.display().to_string(),
        }),
        Err(_) => checks.push(DiagnosticCheck {
            label: tr(es, "Proceso aislado de claves (firmica-key-worker)", "Isolated key worker (firmica-key-worker)").to_owned(),
            status: DiagnosticStatus::Warn,
            detail: tr(
                es,
                "No encontrado junto al ejecutable o con permisos inseguros. Ejecuta `cargo xtask build` o reinstala Firmica.",
                "Not found beside the executable or unsafe permissions. Run `cargo xtask build` or reinstall Firmica.",
            ).to_owned(),
        }),
    }

    // 2. Configuration (config.toml)
    let cfg_opt = match signing_config::load() {
        Ok(cfg) => {
            let level = cfg.effective_signature_level().as_str();
            let proxy_note = cfg
                .active_proxy()
                .map(|p| format!(" · proxy {}", p.redacted_url()))
                .unwrap_or_default();
            let tsa_note = cfg
                .active_tsa_url()
                .map(|u| format!(" · TSA {u}"))
                .unwrap_or_default();
            checks.push(DiagnosticCheck {
                label: tr(
                    es,
                    "Configuración (config.toml)",
                    "Configuration (config.toml)",
                )
                .to_owned(),
                status: DiagnosticStatus::Ok,
                detail: format!(
                    "v{} · {} {level}{tsa_note}{proxy_note}",
                    cfg.schema_version,
                    tr(es, "nivel por defecto", "default level"),
                ),
            });
            Some(cfg)
        }
        Err(err) => {
            checks.push(DiagnosticCheck {
                label: tr(
                    es,
                    "Configuración (config.toml)",
                    "Configuration (config.toml)",
                )
                .to_owned(),
                status: DiagnosticStatus::Warn,
                detail: err.to_string(),
            });
            None
        }
    };

    // 3. Direct PC/SC DNIe & PKCS#11 modules
    let dnie_enabled = cfg_opt
        .as_ref()
        .map(|c| c.keystore.enable_direct_dnie_pcsc)
        .unwrap_or(true);
    let mods = module_config::list().unwrap_or_default();
    let enabled_mods = mods.iter().filter(|m| m.enabled).count();
    let detected_mods = module_config::detect_system_modules().len();
    checks.push(DiagnosticCheck {
        label: tr(es, "DNIe directo (PC/SC) y módulos PKCS#11", "Direct DNIe (PC/SC) & PKCS#11 modules").to_owned(),
        status: if dnie_enabled || enabled_mods > 0 {
            DiagnosticStatus::Ok
        } else {
            DiagnosticStatus::Info
        },
        detail: if es {
            format!(
                "DNIe PC/SC directo: {} · {} módulo(s) PKCS#11 autorizado(s) ({} sin autorizar detectado(s))",
                if dnie_enabled { "activo" } else { "desactivado" },
                enabled_mods,
                detected_mods
            )
        } else {
            format!(
                "Direct PC/SC DNIe: {} · {} authorized PKCS#11 module(s) ({} unapproved system driver(s) detected)",
                if dnie_enabled { "enabled" } else { "disabled" },
                enabled_mods,
                detected_mods
            )
        },
    });

    // 4. Firefox / Mozilla NSS profile
    let nss_detail = match nss_config::active_profile() {
        Ok(Some(path)) => (DiagnosticStatus::Ok, path.display().to_string()),
        Ok(None) => (
            DiagnosticStatus::Info,
            tr(
                es,
                "Sin perfil NSS seleccionado (opcional si usas almacén del sistema o DNIe directo)",
                "No NSS profile selected (optional if using OS store or direct DNIe)",
            )
            .to_owned(),
        ),
        Err(_) => (
            DiagnosticStatus::Warn,
            tr(
                es,
                "Error al inspeccionar el perfil NSS.",
                "Could not inspect NSS profile.",
            )
            .to_owned(),
        ),
    };
    checks.push(DiagnosticCheck {
        label: tr(
            es,
            "Perfil Firefox / Mozilla NSS",
            "Firefox / Mozilla NSS profile",
        )
        .to_owned(),
        status: nss_detail.0,
        detail: nss_detail.1,
    });

    // 5. Local TLS profile & browser trust
    match local_tls::Profiles::system()
        .and_then(|p| p.ensure_initialized())
        .and_then(local_tls::Profile::status)
    {
        Ok(status) => {
            let trust = browser_trust::inspect(&status.trust_certificate, &status.fingerprint).ok();
            let all_trusted = trust.as_ref().is_some_and(|r| r.all_trusted());
            let total_targets = trust.as_ref().map(|r| r.targets.len()).unwrap_or(0);
            let diag_status = if status.expires_soon || (total_targets > 0 && !all_trusted) {
                DiagnosticStatus::Warn
            } else {
                DiagnosticStatus::Ok
            };
            let detail = if es {
                format!(
                    "CA local válida hasta {} · {} navegador(es) detectado(s) ({})",
                    status.expires,
                    total_targets,
                    if all_trusted {
                        "confianza instalada"
                    } else {
                        "pendiente de instalar confianza"
                    }
                )
            } else {
                format!(
                    "Local CA valid until {} · {} browser(s) detected ({})",
                    status.expires,
                    total_targets,
                    if all_trusted {
                        "trust installed"
                    } else {
                        "trust not installed yet"
                    }
                )
            };
            checks.push(DiagnosticCheck {
                label: tr(
                    es,
                    "TLS local y confianza del navegador",
                    "Local TLS & browser trust",
                )
                .to_owned(),
                status: diag_status,
                detail,
            });
        }
        Err(_) => checks.push(DiagnosticCheck {
            label: tr(
                es,
                "TLS local y confianza del navegador",
                "Local TLS & browser trust",
            )
            .to_owned(),
            status: DiagnosticStatus::Warn,
            detail: tr(
                es,
                "Perfil TLS local no inicializado.",
                "Local TLS profile not initialized.",
            )
            .to_owned(),
        }),
    }

    // 6. afirma:// URI handler
    let (h_status, h_detail) = match handler_status::inspect() {
        handler_status::HandlerState::FirmicaActive => (
            DiagnosticStatus::Ok,
            tr(es, "Registrado para Firmica", "Registered to Firmica").to_owned(),
        ),
        handler_status::HandlerState::OtherHandler(other) => (
            DiagnosticStatus::Warn,
            if es {
                format!("Asignado actualmente a otra aplicación: {other}")
            } else {
                format!("Currently handled by another application: {other}")
            },
        ),
        handler_status::HandlerState::NotRegistered => (
            DiagnosticStatus::Warn,
            tr(
                es,
                "No registrado todavía (actívalo en Ajustes → Firma desde el navegador)",
                "Not registered yet (enable in Settings → Browser signing)",
            )
            .to_owned(),
        ),
        handler_status::HandlerState::Unavailable => (
            DiagnosticStatus::Info,
            tr(
                es,
                "Comprobación del manejador no disponible en este entorno",
                "Handler check unavailable in this environment",
            )
            .to_owned(),
        ),
    };
    checks.push(DiagnosticCheck {
        label: tr(
            es,
            "Manejador de enlaces afirma://",
            "afirma:// URI handler",
        )
        .to_owned(),
        status: h_status,
        detail: h_detail,
    });

    // 7. EU TSL cache & persisted trust store
    let cached_tsls = local_tls::default_tsl_cache_dir()
        .ok()
        .and_then(|dir| std::fs::read_dir(dir).ok())
        .map(|entries| entries.filter_map(Result::ok).count())
        .unwrap_or(0);
    let saved_anchors = cfg_opt
        .as_ref()
        .map(|c| c.verification.trusted_anchor_paths.len())
        .unwrap_or(0);
    let saved_lotl = cfg_opt
        .as_ref()
        .map(|c| c.verification.lotl_signer_paths.len())
        .unwrap_or(0);
    checks.push(DiagnosticCheck {
        label: tr(es, "Almacén de confianza y caché EU TSL", "Trust store & EU TSL cache").to_owned(),
        status: if saved_anchors > 0 || cached_tsls > 0 {
            DiagnosticStatus::Ok
        } else {
            DiagnosticStatus::Info
        },
        detail: if es {
            format!(
                "{saved_anchors} fichero(s) CA/TSL guardado(s) · {saved_lotl} firmante(s) OJ LOTL · {cached_tsls} archivo(s) en caché TSL"
            )
        } else {
            format!(
                "{saved_anchors} saved CA/TSL file(s) · {saved_lotl} OJ LOTL signer(s) · {cached_tsls} cached TSL file(s)"
            )
        },
    });

    checks
}

#[component]
fn Diagnostics() -> Element {
    let es = ui::use_spanish();
    let capabilities = if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
        ui::Capabilities::Desktop
    } else {
        ui::Capabilities::ReviewOnly
    };
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let checks = {
        let mut state = use_signal(Vec::<ui::DiagnosticCheck>::new);
        use_effect(move || {
            let lang_es = es;
            spawn(async move {
                let live =
                    tokio::task::spawn_blocking(move || collect_desktop_diagnostics(lang_es))
                        .await
                        .unwrap_or_default();
                state.set(live);
            });
        });
        state()
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let checks = Vec::new();
    rsx! { ui::Diagnostics { capabilities, checks } }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn BrowserSetup() -> Element {
    rsx! { views::BrowserSetup {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn Pkcs11Setup() -> Element {
    rsx! { views::Pkcs11Setup {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn NssSetup() -> Element {
    rsx! { views::NssSetup {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn TsaSetup() -> Element {
    rsx! { views::TsaSetup {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn CscSetup() -> Element {
    rsx! { views::CscSetup {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn SigningPreferences() -> Element {
    rsx! { views::SigningPreferences {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn PublicCertificates() -> Element {
    rsx! { views::PublicCertificates {} }
}
