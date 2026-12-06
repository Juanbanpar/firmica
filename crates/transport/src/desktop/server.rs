use super::{connection, session::Session, validate_origin, PendingRequest, TransportError};
use firmica_protocol::WebSocketBootstrap;
use std::{
    collections::BTreeSet,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch, Mutex, Notify, Semaphore},
    time::Instant,
};
use tokio_rustls::rustls;

const OPERATION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_SESSION_LIFETIME: Duration = Duration::from_secs(600);

/// Live control handle for a running [`Server`].
///
/// Allows checking whether a reviewed operation is currently in flight,
/// shutting down an idle listener cleanly, and—for managed listeners—updating
/// the authorized origin allowlist after explicit user approval.
#[derive(Clone)]
pub struct ServerControl {
    origins: Option<watch::Sender<Arc<BTreeSet<String>>>>,
    busy: Arc<AtomicBool>,
    shutdown: watch::Sender<bool>,
}

impl ServerControl {
    /// Returns `true` while an operation is awaiting user review or its async
    /// result has not yet been retrieved by the browser.
    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::Acquire)
    }

    /// Requests graceful shutdown of the listener and aborts active connections.
    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    /// Replaces the authorized origin allowlist for a managed listener.
    /// Every origin must be canonical; immutable listeners reject updates.
    pub fn update_origins(&self, origins: BTreeSet<String>) -> Result<(), TransportError> {
        let Some(sender) = &self.origins else {
            return Err(TransportError::Origin);
        };
        for origin in &origins {
            validate_origin(origin)?;
        }
        let _ = sender.send(Arc::new(origins));
        Ok(())
    }
}

/// IPv4 loopback listener with explicitly authorized browser origins.
///
/// Each admitted operation has at most 120 seconds before expiry, and the
/// listener exits after at most 10 minutes across sequential operations.
pub struct Server {
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    origins_rx: watch::Receiver<Arc<BTreeSet<String>>>,
    origins_tx: Option<watch::Sender<Arc<BTreeSet<String>>>>,
    rejected_origins: Option<mpsc::Sender<String>>,
    session: Arc<Mutex<Session>>,
    busy: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl Server {
    /// Binds a listener for one explicitly authorized browser origin.
    pub async fn bind(
        bootstrap: WebSocketBootstrap,
        tls: Arc<rustls::ServerConfig>,
        origin: String,
    ) -> Result<Self, TransportError> {
        Self::bind_origins(bootstrap, tls, BTreeSet::from([origin])).await
    }

    /// Binds a listener with an immutable authorization snapshot. Every origin
    /// must be canonical, and an empty set is rejected. The first authenticated
    /// message binds the session to its connection's origin, including reconnects.
    pub async fn bind_origins(
        bootstrap: WebSocketBootstrap,
        tls: Arc<rustls::ServerConfig>,
        origins: BTreeSet<String>,
    ) -> Result<Self, TransportError> {
        if origins.is_empty() {
            return Err(TransportError::Origin);
        }
        Self::bind_checked(bootstrap, tls, origins, None, false).await
    }

    /// Binds a managed listener with an observer channel that receives canonical
    /// HTTP(S) origins rejected with HTTP 403 at the WebSocket upgrade boundary.
    ///
    /// Permits an empty allowlist so the caller can surface blocked origins for
    /// explicit user authorization and apply updates live via [`Self::control`];
    /// unauthorized connections are never upgraded.
    pub async fn bind_managed(
        bootstrap: WebSocketBootstrap,
        tls: Arc<rustls::ServerConfig>,
        origins: BTreeSet<String>,
        rejected_origins: mpsc::Sender<String>,
    ) -> Result<Self, TransportError> {
        Self::bind_checked(bootstrap, tls, origins, Some(rejected_origins), true).await
    }

    async fn bind_checked(
        bootstrap: WebSocketBootstrap,
        tls: Arc<rustls::ServerConfig>,
        origins: BTreeSet<String>,
        rejected_origins: Option<mpsc::Sender<String>>,
        mutable_origins: bool,
    ) -> Result<Self, TransportError> {
        for origin in &origins {
            validate_origin(origin)?;
        }
        let mut last_error = None;
        for port in &bootstrap.ports {
            match TcpListener::bind((Ipv4Addr::LOCALHOST, *port)).await {
                Ok(listener) => {
                    return Ok(Self::with_listener(
                        listener,
                        bootstrap,
                        tls,
                        origins,
                        rejected_origins,
                        mutable_origins,
                    ))
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| io::Error::other("no listener port"))
            .into())
    }

    fn with_listener(
        listener: TcpListener,
        bootstrap: WebSocketBootstrap,
        tls: Arc<rustls::ServerConfig>,
        origins: BTreeSet<String>,
        rejected_origins: Option<mpsc::Sender<String>>,
        mutable_origins: bool,
    ) -> Self {
        let (origins_tx, origins_rx) = watch::channel(Arc::new(origins));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let busy = Arc::new(AtomicBool::new(false));
        Self {
            listener,
            tls,
            origins_rx,
            origins_tx: mutable_origins.then_some(origins_tx),
            rejected_origins,
            session: Arc::new(Mutex::new(Session::new(bootstrap, busy.clone()))),
            busy,
            shutdown_tx,
            shutdown_rx,
        }
    }

    /// Returns a control handle to inspect active work, shut down an idle
    /// listener, or update authorized origins on a managed listener.
    pub fn control(&self) -> ServerControl {
        ServerControl {
            origins: self.origins_tx.clone(),
            busy: self.busy.clone(),
            shutdown: self.shutdown_tx.clone(),
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        self.listener.local_addr()
    }

    /// Runs until idle expiry, maximum session lifetime, shutdown, or
    /// cancellation by dropping this future. All child connections are aborted
    /// on exit. At most four concurrent connections and one in-flight operation
    /// at a time are admitted.
    pub async fn run(
        mut self,
        requests: mpsc::Sender<PendingRequest>,
    ) -> Result<(), TransportError> {
        let mut tasks = tokio::task::JoinSet::new();
        let permits = Arc::new(Semaphore::new(4));
        let activity_reset = Arc::new(Notify::new());
        let idle_deadline = tokio::time::sleep(OPERATION_IDLE_TIMEOUT);
        let hard_deadline = tokio::time::sleep(MAX_SESSION_LIFETIME);
        tokio::pin!(idle_deadline);
        tokio::pin!(hard_deadline);
        loop {
            tokio::select! {
                _ = &mut idle_deadline => break,
                _ = &mut hard_deadline => break,
                _ = activity_reset.notified() => {
                    idle_deadline.as_mut().reset(Instant::now() + OPERATION_IDLE_TIMEOUT);
                }
                changed = self.shutdown_rx.changed() => {
                    if changed.is_err() || *self.shutdown_rx.borrow() {
                        break;
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                accepted = self.listener.accept() => {
                    let (stream, remote) = accepted?;
                    if remote.ip() != Ipv4Addr::LOCALHOST { continue; }
                    let Ok(permit) = permits.clone().try_acquire_owned() else { continue; };
                    let tls = self.tls.clone();
                    let origins = self.origins_rx.clone();
                    let rejected_origins = self.rejected_origins.clone();
                    let session = self.session.clone();
                    let activity_reset = activity_reset.clone();
                    let requests = requests.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        // Errors contain library-provided untrusted details; do not log them.
                        let _ = connection::handle(
                            stream,
                            tls,
                            origins,
                            rejected_origins,
                            session,
                            activity_reset,
                            requests,
                        )
                        .await;
                    });
                }
            }
        }
        tasks.abort_all();
        Ok(())
    }
}
