//! Native invocation adapter for the Dioxus desktop entry point.
use clap::Parser;
use dioxus::prelude::*;
use firmica_core::{Inbox, IncomingReview, ReviewOutcome};
use firmica_protocol::{Operation, ProtocolRequest, WebSocketBootstrap};
use firmica_transport::{Decision, PendingRequest, Server, ServerConfig, ServerControl};
use std::{
    collections::{BTreeSet, HashSet},
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
};

static INBOX: OnceLock<Inbox> = OnceLock::new();
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
static BROWSER_ALERTS: OnceLock<BrowserAlerts> = OnceLock::new();
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
static ACTIVE_SERVER: OnceLock<Mutex<Option<ServerControl>>> = OnceLock::new();
#[cfg(windows)]
mod windows;
pub fn inbox() -> Inbox {
    INBOX.get_or_init(Inbox::default).clone()
}

/// Non-signing browser connection notices surfaced to the desktop UI.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BrowserAlert {
    MissingTlsProfile,
    BlockedOrigin(String),
    LegacyServiceUnsupported,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Clone)]
pub struct BrowserAlerts {
    pub sender: async_channel::Sender<BrowserAlert>,
    pub receiver: async_channel::Receiver<BrowserAlert>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl Default for BrowserAlerts {
    fn default() -> Self {
        let (sender, receiver) = async_channel::bounded(4);
        Self { sender, receiver }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn browser_alerts() -> BrowserAlerts {
    BROWSER_ALERTS.get_or_init(BrowserAlerts::default).clone()
}

/// Push an updated canonical origin allowlist to any running managed WSS listener
/// so newly authorized websites can connect immediately without waiting for timeout.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn refresh_browser_origins(origins: &BTreeSet<String>) {
    let slot = ACTIVE_SERVER.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = slot.lock() {
        if let Some(control) = guard.as_ref() {
            let _ = control.update_origins(origins.clone());
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn set_active_server(control: Option<ServerControl>) {
    let slot = ACTIVE_SERVER.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = control;
    }
}

#[derive(Parser)]
#[command(
    about = "Firmica electronic-signature client",
    args_conflicts_with_subcommands = true
)]
struct Arguments {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[command(subcommand)]
    command: Option<LocalCommand>,
    /// Optional afirma:// invocation; it is parsed but never executed as a command.
    uri: Option<String>,
    /// Override the per-user WSS profile with an explicit certificate and key.
    #[arg(long, requires_all = ["tls_key", "origin"])]
    tls_cert: Option<PathBuf>,
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    #[arg(long, requires = "tls_cert")]
    origin: Option<String>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(clap::Subcommand)]
enum LocalCommand {
    /// Configure local browser TLS without modifying any trust store.
    Tls {
        #[command(subcommand)]
        command: crate::local_tls::Command,
    },
    /// Sign a document headlessly using a PKCS#12 keystore in the isolated key worker.
    Sign(crate::cli::SignArgs),
    /// Verify a signed document offline (or with explicit trust anchors / TSL / revocation).
    Verify(Box<crate::cli::VerifyArgs>),
    /// Verify a standalone X.509 certificate (PEM or DER) under RFC 5280 / ETSI / eIDAS TSL.
    VerifyCert(crate::cli::VerifyCertArgs),
    /// Verify a standalone RFC 3161 timestamp token (`.tsr` / `.tst`) and eIDAS QTSA/TSA status.
    VerifyTimestamp(crate::cli::VerifyTimestampArgs),
    /// Verify a standalone RFC 4998 (ASN.1) or RFC 6283 (XMLERS) Evidence Record.
    VerifyEr(crate::cli::VerifyErArgs),
    /// Parse and verify an ETSI TS 119 602 List of Trusted Entities (LoTE / LoLoTE).
    VerifyLote(crate::cli_eidas2::VerifyLoteArgs),
    /// Validate a 1-QWAC or 2-QWAC website certificate (offline or with opt-in --online probe).
    VerifyQwac(crate::cli_eidas2::VerifyQwacArgs),
    /// Create an ETSI TS 119 411-5 2-QWAC TLS-Certificate-Binding-v1 Compact JAdES JWS.
    CreateQwac2Binding(crate::cli_eidas2::CreateQwac2BindingArgs),
    /// Verify an eIDAS 2.0 EAA / QEAA / PuB-EAA / PID (SD-JWT VC or ISO/IEC 18013-5 mdoc).
    VerifyEaa(crate::cli_eidas2::VerifyEaaArgs),
    /// Sign a payload as ETSI TS 119 152-1 CB-AdES (COSE_Sign1) using a PKCS#12 keystore.
    SignCbades(crate::cli_eidas2::SignCbadesArgs),
    /// Audit a PDF document against ISO 19005-1/-2/-3/-4 (PDF/A-1/2/3/4) conformance rules.
    VerifyPdfa(crate::cli_eidas2::VerifyPdfaArgs),
}

enum BrowserTls {
    Explicit(Arc<ServerConfig>, String),
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    Managed,
}

enum SnapshotError {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    MissingProfile,
    Message(&'static str),
}

impl BrowserTls {
    async fn snapshot(&self) -> Result<(Arc<ServerConfig>, BTreeSet<String>, bool), SnapshotError> {
        match self {
            Self::Explicit(tls, origin) => {
                Ok((tls.clone(), BTreeSet::from([origin.clone()]), false))
            }
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            Self::Managed => tokio::task::spawn_blocking(|| {
                let profile = crate::local_tls::Profiles::system()
                    .and_then(|profiles| profiles.ensure_initialized())
                    .map_err(|error| match error {
                        crate::local_tls::Error::Missing => SnapshotError::MissingProfile,
                        _ => SnapshotError::Message("invalid local TLS profile"),
                    })?;
                let tls = firmica_transport::load_tls(&profile.certificate, &profile.key)
                    .map_err(|_| SnapshotError::Message("invalid local TLS identity"))?;
                Ok((tls, profile.origins, true))
            })
            .await
            .map_err(|_| SnapshotError::Message("cannot load the local TLS profile"))?,
        }
    }
}

pub fn launch(app: fn() -> Element) -> Result<(), String> {
    let args = Arguments::parse();
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if let Some(command) = args.command {
        return match command {
            LocalCommand::Tls { command } => {
                crate::local_tls::execute(command).map_err(|e| e.to_string())
            }
            LocalCommand::Sign(sign_args) => {
                crate::cli::execute_sign(sign_args).map_err(|e| e.to_string())
            }
            LocalCommand::Verify(verify_args) => {
                crate::cli::execute_verify(*verify_args).map_err(|e| e.to_string())
            }
            LocalCommand::VerifyCert(cert_args) => {
                crate::cli::execute_verify_cert(cert_args).map_err(|e| e.to_string())
            }
            LocalCommand::VerifyTimestamp(ts_args) => {
                crate::cli::execute_verify_timestamp(ts_args).map_err(|e| e.to_string())
            }
            LocalCommand::VerifyEr(er_args) => {
                crate::cli::execute_verify_er(er_args).map_err(|e| e.to_string())
            }
            LocalCommand::VerifyLote(lote_args) => {
                crate::cli_eidas2::execute_verify_lote(lote_args).map_err(|e| e.to_string())
            }
            LocalCommand::VerifyQwac(qwac_args) => {
                crate::cli_eidas2::execute_verify_qwac(qwac_args).map_err(|e| e.to_string())
            }
            LocalCommand::CreateQwac2Binding(b_args) => {
                crate::cli_eidas2::execute_create_qwac2_binding(b_args).map_err(|e| e.to_string())
            }
            LocalCommand::VerifyEaa(eaa_args) => {
                crate::cli_eidas2::execute_verify_eaa(eaa_args).map_err(|e| e.to_string())
            }
            LocalCommand::SignCbades(cb_args) => {
                crate::cli_eidas2::execute_sign_cbades(cb_args).map_err(|e| e.to_string())
            }
            LocalCommand::VerifyPdfa(pdfa_args) => {
                crate::cli_eidas2::execute_verify_pdfa(pdfa_args).map_err(|e| e.to_string())
            }
        };
    }
    if let Some(uri) = &args.uri {
        ProtocolRequest::parse(uri).map_err(|e| e.to_string())?;
    }
    let (sender, receiver) = tokio::sync::mpsc::channel::<String>(8);
    #[cfg(target_os = "linux")]
    let _instance = match linux::primary_or_forward(args.uri.as_deref(), sender.clone())? {
        Some(instance) => instance,
        None => return Ok(()),
    };
    let runtime = tokio::runtime::Runtime::new().map_err(|_| "cannot start async runtime")?;
    #[cfg(windows)]
    let _instance = match runtime
        .block_on(windows::primary_or_forward(
            args.uri.as_deref(),
            sender.clone(),
        ))
        .map_err(|_| "cannot establish private Windows invocation channel")?
    {
        Some(instance) => instance,
        None => return Ok(()),
    };
    let origin = args.origin;
    if let Some(origin) = &origin {
        firmica_transport::validate_origin(origin).map_err(|e| e.to_string())?;
    }
    let browser_tls = match (&args.tls_cert, &args.tls_key, origin) {
        (Some(cert), Some(key), Some(origin)) => Some(BrowserTls::Explicit(
            firmica_transport::load_tls(cert, key).map_err(|e| e.to_string())?,
            origin,
        )),
        _ => {
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            let configuration = Some(BrowserTls::Managed);
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
            let configuration = None;
            configuration
        }
    };
    let initial = args.uri;
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if matches!(browser_tls, Some(BrowserTls::Managed)) {
        runtime.spawn(async {
            let _ = tokio::task::spawn_blocking(|| {
                crate::local_tls::Profiles::system()
                    .and_then(|profiles| profiles.ensure_initialized())
            })
            .await;
        });
    }
    runtime.spawn(async move {
        let mut receiver = receiver;
        let mut active_server: Option<(ServerControl, tokio::task::JoinHandle<()>)> = None;
        while let Some(uri) = receiver.recv().await {
            let Ok(request) = ProtocolRequest::parse(&uri) else {
                eprintln!("Firmica: rejected invalid invocation");
                continue;
            };
            if request.operation == Operation::WebSocket {
                if let Some((control, task)) = active_server.as_ref() {
                    if !task.is_finished() {
                        // A second URI must not terminate or replace an active browser review.
                        if control.is_busy() {
                            eprintln!("Firmica: WSS session already active");
                            continue;
                        }
                        // An idle listener (finished operation or blocked-origin retry) can
                        // shut down cleanly so the browser's new session binds immediately.
                        control.shutdown();
                        if let Some((_, old_task)) = active_server.take() {
                            let _ =
                                tokio::time::timeout(std::time::Duration::from_secs(2), old_task)
                                    .await;
                        }
                    } else {
                        active_server = None;
                    }
                }
                let Some(browser_tls) = &browser_tls else {
                    eprintln!("Firmica: WSS requires TLS configuration");
                    continue;
                };
                let Ok(bootstrap) = WebSocketBootstrap::from_request(&request) else {
                    eprintln!("Firmica: unsupported WSS bootstrap");
                    continue;
                };
                let (tls, origins, managed) = match browser_tls.snapshot().await {
                    Ok(snapshot) => snapshot,
                    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                    Err(SnapshotError::MissingProfile) => {
                        let _ = browser_alerts()
                            .sender
                            .try_send(BrowserAlert::MissingTlsProfile);
                        eprintln!("Firmica: WSS requires TLS configuration");
                        continue;
                    }
                    Err(SnapshotError::Message(error)) => {
                        eprintln!("Firmica: {error}");
                        continue;
                    }
                };
                if !managed && origins.is_empty() {
                    eprintln!("Firmica: no browser origins authorized");
                    continue;
                }
                let server = if managed {
                    let (rejected_tx, mut rejected_rx) = tokio::sync::mpsc::channel::<String>(4);
                    let server =
                        match Server::bind_managed(bootstrap, tls, origins, rejected_tx).await {
                            Ok(server) => server,
                            Err(_) => {
                                eprintln!("Firmica: cannot bind WSS listener");
                                continue;
                            }
                        };
                    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                    tokio::spawn(async move {
                        let mut seen = HashSet::new();
                        while let Some(origin) = rejected_rx.recv().await {
                            if seen.insert(origin.clone()) {
                                let _ = browser_alerts()
                                    .sender
                                    .try_send(BrowserAlert::BlockedOrigin(origin));
                            }
                        }
                    });
                    server
                } else {
                    match Server::bind_origins(bootstrap, tls, origins).await {
                        Ok(server) => server,
                        Err(_) => {
                            eprintln!("Firmica: cannot bind WSS listener");
                            continue;
                        }
                    }
                };
                let control = server.control();
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                set_active_server(Some(control.clone()));
                let (requests, mut pending) = tokio::sync::mpsc::channel::<PendingRequest>(1);
                let handle = tokio::spawn(async move {
                    let _ = server.run(requests).await;
                });
                active_server = Some((control, handle));
                tokio::spawn(async move {
                    while let Some(pending) = pending.recv().await {
                        tokio::spawn(forward_review(pending, inbox()));
                    }
                });
            } else if request.operation == Operation::Service {
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                let _ = browser_alerts()
                    .sender
                    .try_send(BrowserAlert::LegacyServiceUnsupported);
                eprintln!("Firmica: legacy HTTPS socket transport is not implemented");
            } else if inbox()
                .sender
                .try_send(IncomingReview {
                    request,
                    browser_origin: None,
                    reply: None,
                })
                .is_err()
            {
                eprintln!("Firmica: invocation queue is full");
            }
        }
    });
    if let Some(uri) = initial {
        sender
            .try_send(uri)
            .map_err(|_| "invocation queue is full")?;
    }
    let native_events = sender.clone();
    let config = dioxus::desktop::Config::new()
        .with_window(
            dioxus::desktop::WindowBuilder::new()
                .with_title("Firmica")
                .with_inner_size(dioxus::desktop::tao::dpi::LogicalSize::new(1060, 760))
                .with_min_inner_size(dioxus::desktop::tao::dpi::LogicalSize::new(520, 460)),
        )
        .with_disable_drag_drop_handler(cfg!(target_os = "linux"))
        .with_navigation_handler(|url| !url.starts_with("file:"))
        .with_custom_event_handler(move |event, _| {
            if let dioxus::desktop::tao::event::Event::Opened { urls } = event {
                for url in urls {
                    let _ = native_events.try_send(url.to_string());
                }
            }
        });
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let config = match dirs::data_local_dir() {
        Some(directory) => {
            config.with_data_directory(directory.join("org.firmica.client").join("webview"))
        }
        None => config,
    };
    dioxus::LaunchBuilder::desktop()
        .with_cfg(config)
        .launch(app);
    drop(runtime);
    Ok(())
}

/// Dropping the UI response receiver invalidates its review when the transport ends.
async fn forward_review(mut pending: PendingRequest, inbox: Inbox) {
    if pending.reply.is_closed() {
        return;
    }
    let (reply, outcome) = async_channel::bounded(1);
    if inbox
        .sender
        .try_send(IncomingReview {
            request: pending.request,
            browser_origin: Some(pending.browser_origin),
            reply: Some(reply),
        })
        .is_err()
    {
        let _ = pending.reply.send(Decision::Unsupported);
        return;
    }
    tokio::select! {
        biased;
        _ = pending.reply.closed() => {},
        result = outcome.recv() => {
            let decision = match result {
                Ok(ReviewOutcome::Unsupported) => Decision::Unsupported,
                Ok(ReviewOutcome::Failed) => Decision::Failed,
                Ok(ReviewOutcome::InvalidParameters) => Decision::InvalidParameters,
                Ok(ReviewOutcome::StoreUnavailable) => Decision::StoreUnavailable,
                Ok(ReviewOutcome::NoCertificates) => Decision::NoCertificates,
                Ok(ReviewOutcome::Signed(result)) => Decision::Signed(result),
                Ok(ReviewOutcome::SelectedCertificate(result)) => {
                    Decision::SelectedCertificate(result)
                }
                Ok(ReviewOutcome::Saved) => Decision::Saved,
                Ok(ReviewOutcome::Loaded(result)) => Decision::Loaded(result),
                Ok(ReviewOutcome::Batched(result)) => Decision::Batched(result),
                _ => Decision::Reject,
            };
            let _ = pending.reply.send(decision);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{sync::oneshot, time::timeout};

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn provisioning_commands_are_separate_from_invocation_arguments() {
        assert!(Arguments::try_parse_from(["firmica", "tls", "init"]).is_ok());
        assert!(Arguments::try_parse_from([
            "firmica",
            "tls",
            "init",
            "--origin",
            "https://example.invalid"
        ])
        .is_ok());
        assert!(Arguments::try_parse_from(["firmica", "tls", "status"]).is_ok());
        assert!(Arguments::try_parse_from(["firmica", "tls", "ensure"]).is_ok());
        assert!(Arguments::try_parse_from(["firmica", "tls", "renew"]).is_ok());
        assert!(Arguments::try_parse_from(["firmica", "tls", "origins", "list"]).is_ok());
        for command in ["add", "remove"] {
            assert!(Arguments::try_parse_from([
                "firmica",
                "tls",
                "origins",
                command,
                "https://example.invalid",
            ])
            .is_ok());
            assert!(Arguments::try_parse_from(["firmica", "tls", "origins", command]).is_err());
        }
        assert!(Arguments::try_parse_from(["firmica", "afirma://save?ver=4"]).is_ok());
        assert!(Arguments::try_parse_from([
            "firmica",
            "--tls-cert",
            "cert",
            "--tls-key",
            "key",
            "--origin",
            "https://example.invalid",
            "afirma://websocket?v=4"
        ])
        .is_ok());
        assert!(Arguments::try_parse_from([
            "firmica",
            "tls",
            "init",
            "--origin",
            "https://example.invalid",
            "afirma://save?ver=4"
        ])
        .is_err());
    }

    fn pending() -> (PendingRequest, oneshot::Receiver<Decision>) {
        let (reply, response) = oneshot::channel();
        (
            PendingRequest {
                request: ProtocolRequest::parse("afirma://sign?ver=4&dat=private").unwrap(),
                browser_origin: "https://signing.example.invalid".into(),
                reply,
            },
            response,
        )
    }

    #[tokio::test]
    async fn transport_cancellation_closes_the_ui_response_path() {
        let inbox = Inbox::default();
        let (pending, response) = pending();
        let task = tokio::spawn(forward_review(pending, inbox.clone()));
        let incoming = inbox.receiver.recv().await.unwrap();
        assert_eq!(
            incoming.browser_origin.as_deref(),
            Some("https://signing.example.invalid")
        );
        let reply = incoming.reply.unwrap();
        assert!(!reply.is_closed());
        drop(response);
        timeout(Duration::from_secs(1), reply.closed())
            .await
            .unwrap();
        task.await.unwrap();
        assert!(reply.try_send(ReviewOutcome::Unsupported).is_err());
    }

    #[tokio::test]
    async fn ui_decisions_reach_the_transport() {
        for (outcome, expected) in [
            (ReviewOutcome::Rejected, Decision::Reject),
            (ReviewOutcome::Unsupported, Decision::Unsupported),
            (
                ReviewOutcome::InvalidParameters,
                Decision::InvalidParameters,
            ),
            (ReviewOutcome::Failed, Decision::Failed),
            (ReviewOutcome::StoreUnavailable, Decision::StoreUnavailable),
            (ReviewOutcome::NoCertificates, Decision::NoCertificates),
            (
                ReviewOutcome::Signed(
                    firmica_protocol::signing::SignResponse::new(&[1], &[2]).unwrap(),
                ),
                Decision::Signed(firmica_protocol::signing::SignResponse::new(&[1], &[2]).unwrap()),
            ),
            (
                ReviewOutcome::SelectedCertificate(
                    firmica_protocol::signing::SelectCertResponse::new(&[1, 2]).unwrap(),
                ),
                Decision::SelectedCertificate(
                    firmica_protocol::signing::SelectCertResponse::new(&[1, 2]).unwrap(),
                ),
            ),
            (ReviewOutcome::Saved, Decision::Saved),
            (
                ReviewOutcome::Loaded(
                    firmica_protocol::signing::LoadResponse::new(&[("a.txt", b"ok")], false)
                        .unwrap(),
                ),
                Decision::Loaded(
                    firmica_protocol::signing::LoadResponse::new(&[("a.txt", b"ok")], false)
                        .unwrap(),
                ),
            ),
            (
                ReviewOutcome::Batched(
                    firmica_protocol::signing::BatchResponse::new(
                        &[firmica_protocol::signing::BatchItemResult {
                            id: "1".into(),
                            status: firmica_protocol::signing::BatchItemStatus::DoneAndSaved,
                            signature: Some(vec![1]),
                            description: None,
                        }],
                        Some(&[2]),
                    )
                    .unwrap(),
                ),
                Decision::Batched(
                    firmica_protocol::signing::BatchResponse::new(
                        &[firmica_protocol::signing::BatchItemResult {
                            id: "1".into(),
                            status: firmica_protocol::signing::BatchItemStatus::DoneAndSaved,
                            signature: Some(vec![1]),
                            description: None,
                        }],
                        Some(&[2]),
                    )
                    .unwrap(),
                ),
            ),
        ] {
            let inbox = Inbox::default();
            let (pending, response) = pending();
            let task = tokio::spawn(forward_review(pending, inbox.clone()));
            let reply = inbox.receiver.recv().await.unwrap().reply.unwrap();
            reply.try_send(outcome).unwrap();
            assert_eq!(response.await.unwrap(), expected);
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn expired_request_is_not_queued() {
        let inbox = Inbox::default();
        let (pending, response) = pending();
        drop(response);
        forward_review(pending, inbox.clone()).await;
        assert!(inbox.receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn full_inbox_returns_unsupported_without_waiting_for_the_ui() {
        let inbox = Inbox::default();
        for _ in 0..8 {
            inbox
                .sender
                .try_send(IncomingReview {
                    request: ProtocolRequest::parse("afirma://save?").unwrap(),
                    browser_origin: None,
                    reply: None,
                })
                .unwrap_or_else(|_| panic!("test inbox filled too early"));
        }
        let (pending, response) = pending();
        forward_review(pending, inbox).await;
        assert_eq!(response.await.unwrap(), Decision::Unsupported);
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use firmica_protocol::MAX_URI_BYTES;
    use std::{
        fs,
        os::unix::{
            fs::{DirBuilderExt, MetadataExt},
            net::UnixDatagram,
        },
        time::Duration,
    };

    pub struct Instance {
        path: PathBuf,
        _lock: fs::File,
    }
    impl Drop for Instance {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    /// Per-user, private Unix datagram handoff; never opens a TCP forwarding port.
    pub fn primary_or_forward(
        uri: Option<&str>,
        incoming: tokio::sync::mpsc::Sender<String>,
    ) -> Result<Option<Instance>, String> {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .ok_or("XDG_RUNTIME_DIR is required for Linux invocation")?;
        let uid = rustix::process::geteuid().as_raw();
        fn check(path: &std::path::Path, uid: u32) -> Result<(), String> {
            let metadata = fs::symlink_metadata(path)
                .map_err(|_| "cannot inspect private runtime directory")?;
            if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
                return Err("runtime directory must be owned by this user with mode 0700".into());
            }
            Ok(())
        }
        check(&runtime, uid)?;
        let private = runtime.join("firmica-phase0");
        match fs::DirBuilder::new().mode(0o700).create(&private) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err("cannot create private invocation directory".into()),
        }
        check(&private, uid)?;
        let path = private.join("invocation.sock");
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(private.join("instance.lock"))
            .map_err(|_| "cannot open invocation lock")?;
        match lock.try_lock() {
            Err(fs::TryLockError::WouldBlock) => {
                let socket =
                    UnixDatagram::unbound().map_err(|_| "cannot create invocation sender")?;
                socket
                    .set_write_timeout(Some(Duration::from_secs(1)))
                    .map_err(|_| "cannot configure invocation sender")?;
                // The primary may still be binding its socket. Retry briefly without dropping the URI.
                for attempt in 0..20 {
                    if socket.connect(&path).is_ok() {
                        if let Some(uri) = uri {
                            socket
                                .send(uri.as_bytes())
                                .map_err(|_| "cannot forward invocation")?;
                        }
                        return Ok(None);
                    }
                    if attempt < 19 {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
                Err("running instance has no invocation socket".into())
            }
            Err(_) => Err("cannot lock invocation state".into()),
            Ok(()) => {
                // Only the lock holder can remove a socket left behind by a crashed process.
                if let Ok(metadata) = fs::symlink_metadata(&path) {
                    use std::os::unix::fs::FileTypeExt;
                    if !metadata.file_type().is_socket() || metadata.uid() != uid {
                        return Err("unexpected object at invocation socket path".into());
                    }
                    fs::remove_file(&path).map_err(|_| "cannot remove stale invocation socket")?;
                }
                let socket = UnixDatagram::bind(&path)
                    .map_err(|_| "cannot bind private invocation socket")?;
                std::thread::spawn(move || {
                    let mut bytes = vec![0; MAX_URI_BYTES + 1];
                    while let Ok(length) = socket.recv(&mut bytes) {
                        if length > MAX_URI_BYTES {
                            continue;
                        }
                        if let Ok(uri) = std::str::from_utf8(&bytes[..length]) {
                            if ProtocolRequest::parse(uri).is_ok() {
                                let _ = incoming.try_send(uri.to_owned());
                            }
                        }
                    }
                });
                Ok(Some(Instance { path, _lock: lock }))
            }
        }
    }
}
