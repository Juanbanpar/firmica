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

fn verification_check_trust(req: ui::TrustCheckRequest) -> ui::TrustCheckResult {
    Box::pin(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            use secrecy::ExposeSecretMut;
            let Some(file) = views::file_dialog()
                .add_filter("CA / Trusted List", &["pem", "crt", "cer", "der", "xml"])
                .pick_file()
                .await
            else {
                return ui::TrustCheckOutcome::Cancelled;
            };
            let path = file.path().to_owned();
            let raw = match tokio::task::spawn_blocking(move || {
                let mut secret = signing::read_bounded(&path, 16 * 1024 * 1024).map_err(|_| ())?;
                Ok::<Vec<u8>, ()>(std::mem::take(secret.expose_secret_mut()))
            })
            .await
            {
                Ok(Ok(bytes)) => bytes,
                _ => return ui::TrustCheckOutcome::Failed,
            };
            let Ok((anchors, trusted_lists)) = ltv::load_trust_anchors_and_tsls(&raw) else {
                return ui::TrustCheckOutcome::Failed;
            };
            let proxy = signing_config::load().ok().and_then(|c| c.active_proxy());
            let mut policy = req
                .policy_xml
                .as_deref()
                .and_then(|raw| firmica_core::verification::parse_validation_policy_xml(raw).ok())
                .map(|p| p.policy)
                .unwrap_or_default();
            policy.trust_anchors = anchors.clone();
            policy.trusted_lists = trusted_lists;
            policy.validation_model = req.validation_model;
            let (verification, etsi_report) = ltv::check_document_trust_with_policy(
                req.document_bytes,
                req.original_bytes,
                anchors,
                policy,
                req.fetch_online_revocation,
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
            let mut oj_signers = Vec::new();
            let mut pivot_blobs = Vec::new();
            for file in files {
                let path = file.path().to_owned();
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
            let proxy = signing_config::load().ok().and_then(|c| c.active_proxy());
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
            let anchors = ms_tsl.anchors.clone();
            let mut policy = req
                .policy_xml
                .as_deref()
                .and_then(|raw| firmica_core::verification::parse_validation_policy_xml(raw).ok())
                .map(|p| p.policy)
                .unwrap_or_default();
            policy.trust_anchors = anchors.clone();
            policy.trusted_lists = vec![ms_tsl];
            policy.validation_model = req.validation_model;
            let (verification, etsi_report) = ltv::check_document_trust_with_policy(
                req.document_bytes,
                req.original_bytes,
                anchors,
                policy,
                req.fetch_online_revocation,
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
            let proxy = signing_config::load().ok().and_then(|c| c.active_proxy());
            let probe =
                match firmica_net::probe_website_qwac(&req.website_url, proxy.as_ref()).await {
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
                require_revocation_check: false,
                ..firmica_core::verification::EtsiValidationPolicy::default()
            };
            if let Some(ref raw_trust) = req.trust_material {
                if let Ok((anchors, tsls)) = ltv::load_trust_anchors_and_tsls(raw_trust) {
                    policy.trust_anchors = anchors;
                    policy.trusted_lists = tsls;
                }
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
            // Optional CA / TSL anchor file (needed for online OCSP/CRL issuer resolution).
            let anchors = if req.fetch_online_revocation {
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
            } else {
                Vec::new()
            };

            let cfg = signing_config::load().ok();
            let proxy = cfg.as_ref().and_then(|c| c.active_proxy());
            let tsa_digest = cfg
                .as_ref()
                .map(|c| c.crypto_agility_policy().tsa_digest)
                .unwrap_or(firmica_signing::DigestAlgorithm::Sha256);
            let tsa_url = if req.include_timestamp {
                let Some(url) = tsa_config::load()
                    .ok()
                    .and_then(|t| t.active_url().map(str::to_owned))
                else {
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
    let providers = rsx! {
        Link { class: "settings-row", to: Route::SigningPreferences {},
            Item {
                label: tr(es, "Preferencias de firma y cripto-agilidad", "Signing & crypto-agility preferences").to_owned(),
                description: tr(
                    es,
                    "Algoritmos, políticas, formatos, FacturaE, almacenes y proxy (config.toml)",
                    "Algorithms, policies, formats, FacturaE, keystores, and proxy (config.toml)",
                ).to_owned(),
            }
            AppIcon { icon: Icon::Next }
        }
        Link { class: "settings-row", to: Route::BrowserSetup {},
            Item { label: tr(es, "Firma desde el navegador", "Browser signing").to_owned() }
            AppIcon { icon: Icon::Next }
        }
        Link { class: "settings-row", to: Route::Pkcs11Setup {},
            Item { label: tr(es, "Módulos PKCS#11", "PKCS#11 modules").to_owned() }
            AppIcon { icon: Icon::Next }
        }
        Link { class: "settings-row", to: Route::NssSetup {},
            Item { label: tr(es, "Perfil de Firefox", "Firefox profile").to_owned() }
            AppIcon { icon: Icon::Next }
        }
        Link { class: "settings-row", to: Route::TsaSetup {},
            Item { label: tr(es, "Sellado de tiempo (TSA)", "Timestamping (TSA)").to_owned() }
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
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let providers = VNode::empty();
    rsx! {
        main { class: "page settings-page",
            PageHeading { title: tr(es, "Ajustes", "Settings").to_owned() }
            PreferencesPanel {}
            ui::SavedDrawingSettings {}
            ui::SavedTemplatesSettings {}
            ui::Card { class: "settings-group",
                {providers}
                Link { class: "settings-row", to: Route::Diagnostics {},
                    Item { label: tr(es, "Diagnóstico", "Diagnostics").to_owned() }
                    AppIcon { icon: Icon::Next }
                }
            }
        }
    }
}

#[component]
fn Diagnostics() -> Element {
    let capabilities = if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
        ui::Capabilities::Desktop
    } else {
        ui::Capabilities::ReviewOnly
    };
    rsx! { ui::Diagnostics { capabilities } }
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
