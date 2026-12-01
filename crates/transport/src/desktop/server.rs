use super::{connection, session::Session, validate_origin, PendingRequest, TransportError};
use firmica_protocol::WebSocketBootstrap;
use std::{
    collections::BTreeSet,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, Mutex, Semaphore},
    time::timeout,
};
use tokio_rustls::rustls;

/// IPv4 loopback listener with a fixed set of explicitly authorized browser
/// origins. Server lifetime is at most 120 seconds.
pub struct Server {
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    origins: Arc<BTreeSet<String>>,
    session: Arc<Mutex<Session>>,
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
        for origin in &origins {
            validate_origin(origin)?;
        }
        let mut last_error = None;
        for port in &bootstrap.ports {
            match TcpListener::bind((Ipv4Addr::LOCALHOST, *port)).await {
                Ok(listener) => return Ok(Self::with_listener(listener, bootstrap, tls, origins)),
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
    ) -> Self {
        Self {
            listener,
            tls,
            origins: Arc::new(origins),
            session: Arc::new(Mutex::new(Session::new(bootstrap))),
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        self.listener.local_addr()
    }

    /// Runs until expiry or cancellation by dropping this future. All child connections
    /// are aborted on exit. At most four connections and one operation are admitted.
    pub async fn run(self, requests: mpsc::Sender<PendingRequest>) -> Result<(), TransportError> {
        let mut tasks = tokio::task::JoinSet::new();
        let permits = Arc::new(Semaphore::new(4));
        let deadline = tokio::time::sleep(Duration::from_secs(120));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                accepted = self.listener.accept() => {
                    let (stream, remote) = accepted?;
                    if remote.ip() != Ipv4Addr::LOCALHOST { continue; }
                    let Ok(permit) = permits.clone().try_acquire_owned() else { continue; };
                    let tls = self.tls.clone();
                    let origins = self.origins.clone();
                    let session = self.session.clone();
                    let requests = requests.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        // Errors contain library-provided untrusted details; do not log them.
                        let _ = timeout(Duration::from_secs(90), connection::handle(stream, tls, origins, session, requests)).await;
                    });
                }
            }
        }
        tasks.abort_all();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{load_tls, Decision, PendingRequest, ProtocolError, Server};

    use firmica_protocol::signing::SignResponse;
    use firmica_protocol::{
        ProtocolRequest, WebSocketBootstrap, MAX_URI_BYTES, MAX_WEBSOCKET_REQUEST_BYTES,
    };
    use futures_util::{SinkExt, StreamExt};
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };
    use tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
        sync::mpsc,
        time::timeout,
    };
    use tokio_rustls::{
        client::TlsStream,
        rustls::{
            self,
            pki_types::{pem::PemObject, CertificateDer},
        },
        TlsConnector,
    };
    use tokio_tungstenite::{
        client_async,
        tungstenite::{
            client::IntoClientRequest,
            protocol::{
                frame::{
                    coding::{CloseCode, Data, OpCode},
                    Frame,
                },
                Message,
            },
        },
        WebSocketStream,
    };

    const SESSION: &str = "0123456789abcdef";
    const ORIGIN: &str = "https://example.invalid";
    type Client = WebSocketStream<TlsStream<TcpStream>>;

    struct Peer {
        address: SocketAddr,
        #[cfg(target_os = "linux")]
        certificate: std::path::PathBuf,
        #[cfg(target_os = "linux")]
        authority: std::path::PathBuf,
        _directory: tempfile::TempDir,
        client: Arc<rustls::ClientConfig>,
        requests: mpsc::Receiver<PendingRequest>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Peer {
        async fn start() -> Self {
            Self::configured("4", ORIGIN).await
        }

        async fn configured(version: &str, origin: &str) -> Self {
            Self::with_origins(version, 4, &[origin]).await
        }

        async fn with_origins(version: &str, jvc: u8, origins: &[&str]) -> Self {
            let directory = tempfile::tempdir().unwrap();
            let (certificate, key, authority) =
                crate::test_tls::ephemeral_tls(directory.path(), "IP:127.0.0.1");
            let tls = load_tls(&certificate, &key).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            for certificate in CertificateDer::pem_file_iter(&authority).unwrap() {
                roots.add(certificate.unwrap()).unwrap();
            }
            let client = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let bootstrap = WebSocketBootstrap::from_request(
                &ProtocolRequest::parse(&format!(
                    "afirma://websocket?v={version}&jvc={jvc}&ports=49152&idsession={SESSION}"
                ))
                .unwrap(),
            )
            .unwrap();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = Server::with_listener(
                listener,
                bootstrap,
                tls,
                origins.iter().map(|origin| (*origin).to_owned()).collect(),
            );
            let (sender, requests) = mpsc::channel(1);
            let task = tokio::spawn(async move {
                server.run(sender).await.unwrap();
            });
            Self {
                address,
                #[cfg(target_os = "linux")]
                certificate,
                #[cfg(target_os = "linux")]
                authority,
                _directory: directory,
                client: Arc::new(client),
                requests,
                task,
            }
        }

        async fn connect(&self) -> Client {
            self.connect_with_origins(&[ORIGIN]).await.unwrap()
        }

        async fn connect_with_origins(
            &self,
            origins: &[&str],
        ) -> Result<Client, tokio_tungstenite::tungstenite::Error> {
            let stream = TcpStream::connect(self.address).await.unwrap();
            let stream = TlsConnector::from(self.client.clone())
                .connect("127.0.0.1".try_into().unwrap(), stream)
                .await
                .unwrap();
            let mut request = format!("wss://{}/", self.address)
                .into_client_request()
                .unwrap();
            for origin in origins {
                request
                    .headers_mut()
                    .append("Origin", origin.parse().unwrap());
            }
            client_async(request, stream)
                .await
                .map(|(socket, _)| socket)
        }
    }

    impl Drop for Peer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn received(socket: &mut Client) -> Message {
        timeout(Duration::from_secs(5), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }

    // Keep real time active during TLS and WebSocket I/O so the clock only jumps
    // when the test explicitly advances it.
    async fn elapse(seconds: u64) {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
    }

    #[tokio::test]
    async fn synchronous_review_expires_without_a_decision() {
        let mut peer = Peer::with_origins("4", 3, &[ORIGIN]).await;
        let mut socket = peer.connect().await;
        socket
            .send(Message::Text(
                format!("afirma://cosign?idsession={SESSION}").into(),
            ))
            .await
            .unwrap();
        let pending = timeout(Duration::from_secs(5), peer.requests.recv())
            .await
            .unwrap()
            .unwrap();

        elapse(59).await;
        assert!(!pending.reply.is_closed());
        elapse(2).await;
        assert_eq!(received(&mut socket).await.to_text().unwrap(), "CANCEL");
        assert!(pending.reply.send(Decision::Reject).is_err());
    }

    #[tokio::test]
    async fn asynchronous_review_survives_reconnect_until_listener_expires() {
        let mut peer = Peer::start().await;
        let mut socket = peer.connect().await;
        let sign = Message::Text(format!("afirma://sign?idsession={SESSION}&dat=AA==").into());
        socket.send(sign.clone()).await.unwrap();
        assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
        let mut pending = timeout(Duration::from_secs(5), peer.requests.recv())
            .await
            .unwrap()
            .unwrap();
        socket.close(None).await.unwrap();
        drop(socket);

        elapse(119).await;
        let mut socket = peer.connect().await;
        socket
            .send(Message::Text(
                format!("getresult?idsession={SESSION}").into(),
            ))
            .await
            .unwrap();
        assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
        socket.send(sign).await.unwrap();
        assert_eq!(
            received(&mut socket).await.to_text().unwrap(),
            "err-00:=AF600002 - Operation not supported"
        );
        assert!(peer.requests.try_recv().is_err());

        elapse(2).await;
        timeout(Duration::from_secs(5), pending.reply.closed())
            .await
            .unwrap();
        assert!(pending
            .reply
            .send(Decision::Signed(SignResponse::new(b"A", b"B").unwrap()))
            .is_err());
        timeout(Duration::from_secs(5), &mut peer.task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn concurrent_connections_admit_and_deliver_only_once() {
        async fn exchange(socket: &mut Client, message: &str) -> String {
            socket.send(Message::Text(message.into())).await.unwrap();
            received(socket).await.into_text().unwrap().to_string()
        }

        let mut peer = Peer::start().await;
        let mut first = peer.connect().await;
        let mut second = peer.connect().await;
        let sign = format!("afirma://sign?idsession={SESSION}&dat=AA==");
        let (left, right) = tokio::join!(exchange(&mut first, &sign), exchange(&mut second, &sign));
        let unsupported = ProtocolError::Unsupported.wire("4.1".parse().unwrap());
        let mut replies = [left.as_str(), right.as_str()];
        replies.sort_unstable();
        assert_eq!(replies, ["#wait", unsupported.as_str()]);

        let pending = timeout(Duration::from_secs(5), peer.requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.request.parameter("dat"), Some("AA=="));
        assert!(peer.requests.try_recv().is_err());
        pending
            .reply
            .send(Decision::Signed(SignResponse::new(b"A", b"B").unwrap()))
            .unwrap();

        let poll = format!("getresult?idsession={SESSION}");
        let (left, right) = tokio::join!(exchange(&mut first, &poll), exchange(&mut second, &poll));
        let mut replies = [left.as_str(), right.as_str()];
        replies.sort_unstable();
        assert_eq!(replies, ["QQ==|Qg==", unsupported.as_str()]);
    }

    #[tokio::test]
    async fn listener_certificate_requires_explicit_trust() {
        let peer = Peer::start().await;
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let stream = TcpStream::connect(peer.address).await.unwrap();
        let error = TlsConnector::from(Arc::new(client))
            .connect("127.0.0.1".try_into().unwrap(), stream)
            .await
            .unwrap_err();
        assert!(matches!(
            error.get_ref().and_then(|error| error.downcast_ref()),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ));
        peer.connect().await;
    }

    #[tokio::test]
    async fn exact_origin_authorization_binds_a_session_and_its_result() {
        const OTHER: &str = "https://other.invalid:8443";
        const INVALID_SESSION: &str = "err-00:=AF620010 - Invalid WebSocket session";
        let mut peer = Peer::with_origins("4", 4, &[ORIGIN, OTHER]).await;
        for headers in [
            &[][..],
            &["https://example.invalid:443"],
            &["https://other.invalid"],
            &["https://sub.example.invalid"],
            &[ORIGIN, OTHER],
            &[ORIGIN, ORIGIN],
        ] {
            let error = peer.connect_with_origins(headers).await.unwrap_err();
            assert!(matches!(
                error,
                tokio_tungstenite::tungstenite::Error::Http(response)
                    if response.status() == 403
            ));
        }

        let mut first = peer.connect().await;
        first
            .send(Message::Text("echo=-idsession=wrong@EOF".into()))
            .await
            .unwrap();
        assert_eq!(
            received(&mut first).await.to_text().unwrap(),
            INVALID_SESSION
        );

        let mut owner = peer.connect_with_origins(&[OTHER]).await.unwrap();
        let echo = format!("echo=-idsession={SESSION}@EOF");
        owner
            .send(Message::Text(echo.clone().into()))
            .await
            .unwrap();
        assert_eq!(received(&mut owner).await.to_text().unwrap(), "OK");
        first.send(Message::Text(echo.into())).await.unwrap();
        assert_eq!(
            received(&mut first).await.to_text().unwrap(),
            INVALID_SESSION
        );

        owner
            .send(Message::Text(
                format!("afirma://sign?idsession={SESSION}&dat=AA==").into(),
            ))
            .await
            .unwrap();
        assert_eq!(received(&mut owner).await.to_text().unwrap(), "#wait");
        let pending = timeout(Duration::from_secs(5), peer.requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.browser_origin, OTHER);
        pending.reply.send(Decision::Reject).unwrap();
        owner.close(None).await.unwrap();
        let poll = format!("getresult?idsession={SESSION}");
        first
            .send(Message::Text(poll.clone().into()))
            .await
            .unwrap();
        assert_eq!(
            received(&mut first).await.to_text().unwrap(),
            INVALID_SESSION
        );
        let mut owner = peer.connect_with_origins(&[OTHER]).await.unwrap();
        owner
            .send(Message::Text(poll.clone().into()))
            .await
            .unwrap();
        assert_eq!(
            received(&mut owner).await.to_text().unwrap(),
            "err-11:=AF500001 - Operation cancelled by user"
        );
        owner.send(Message::Text(poll.into())).await.unwrap();
        assert_eq!(
            received(&mut owner).await.to_text().unwrap(),
            ProtocolError::Unsupported.wire("4.1".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn large_requests_authenticate_and_work_with_whole_or_fragmented_messages() {
        let mut peer = Peer::start().await;
        let mut socket = peer.connect().await;
        let data = "A".repeat(1024 * 1024);
        let wrong = format!("afirma://sign?idsession=wrong&dat={data}");
        socket.send(Message::Text(wrong.into())).await.unwrap();
        assert_eq!(
            received(&mut socket).await.to_text().unwrap(),
            "err-00:=AF620010 - Invalid WebSocket session"
        );
        assert!(peer.requests.try_recv().is_err());
        socket.close(None).await.unwrap();
        for fragmented in [false, true] {
            // Each bootstrap permits one operation, so use a fresh server after the first.
            if fragmented {
                peer = Peer::start().await;
            }
            let mut socket = peer.connect().await;
            let uri = format!("afirma://sign?idsession={SESSION}&dat={data}");
            if fragmented {
                let middle = uri.len() / 2;
                socket
                    .send(Message::Frame(Frame::message(
                        uri.as_bytes()[..middle].to_vec(),
                        OpCode::Data(Data::Text),
                        false,
                    )))
                    .await
                    .unwrap();
                assert!(peer.requests.try_recv().is_err());
                socket
                    .send(Message::Frame(Frame::message(
                        uri.as_bytes()[middle..].to_vec(),
                        OpCode::Data(Data::Continue),
                        true,
                    )))
                    .await
                    .unwrap();
            } else {
                socket.send(Message::Text(uri.into())).await.unwrap();
            }
            assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
            let pending = timeout(Duration::from_secs(5), peer.requests.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(pending.request.parameter("dat"), Some(data.as_str()));
            pending.reply.send(Decision::Reject).unwrap();
            socket
                .send(Message::Text(
                    format!("getresult?idsession={SESSION}&extra=unexpected").into(),
                ))
                .await
                .unwrap();
            assert_eq!(
                received(&mut socket).await.to_text().unwrap(),
                "err-00:=AF620010 - Invalid WebSocket session",
            );
            socket
                .send(Message::Text(
                    format!("getresult?idsession={SESSION}").into(),
                ))
                .await
                .unwrap();
            assert_eq!(
                received(&mut socket).await.to_text().unwrap(),
                "err-11:=AF500001 - Operation cancelled by user"
            );
        }
    }

    #[tokio::test]
    async fn oversized_metadata_and_frames_never_reach_the_application() {
        let mut peer = Peer::start().await;
        let mut socket = peer.connect().await;
        socket
            .send(Message::Text(
                format!(
                    "afirma://sign?idsession={SESSION}&unknown={}",
                    "x".repeat(MAX_URI_BYTES)
                )
                .into(),
            ))
            .await
            .unwrap();
        assert!(
            matches!(received(&mut socket).await, Message::Close(Some(frame)) if frame.code == CloseCode::Size)
        );
        assert!(peer.requests.try_recv().is_err());
        let mut socket = peer.connect().await;
        // A masked text frame header declaring too much payload must be rejected
        // before the server receives or allocates the advertised body.
        let mut header = vec![0x81, 0xff];
        header.extend_from_slice(&((MAX_WEBSOCKET_REQUEST_BYTES + 1) as u64).to_be_bytes());
        header.extend_from_slice(&[0; 4]);
        socket.get_mut().write_all(&header).await.unwrap();
        socket.get_mut().flush().await.unwrap();
        let response = timeout(Duration::from_secs(5), socket.next())
            .await
            .unwrap();
        assert!(matches!(
            response,
            None | Some(Err(_)) | Some(Ok(Message::Close(_)))
        ));
        assert!(peer.requests.try_recv().is_err());
        let mut socket = peer.connect().await;
        let chunk_bytes = 1024 * 1024;
        let fragments = MAX_WEBSOCKET_REQUEST_BYTES / chunk_bytes + 1;
        for index in 0..fragments {
            socket
                .send(Message::Frame(Frame::message(
                    vec![b'A'; chunk_bytes],
                    OpCode::Data(if index == 0 {
                        Data::Text
                    } else {
                        Data::Continue
                    }),
                    index + 1 == fragments,
                )))
                .await
                .unwrap();
        }
        // Individually valid frames must not bypass the aggregate message limit.
        let response = timeout(Duration::from_secs(5), socket.next())
            .await
            .unwrap();
        assert!(matches!(
            response,
            None | Some(Err(_)) | Some(Ok(Message::Close(_)))
        ));
        assert!(peer.requests.try_recv().is_err());
        // Invalid connections must not consume the one permitted operation.
        let mut socket = peer.connect().await;
        socket
            .send(Message::Text(
                format!("afirma://sign?idsession={SESSION}&dat=AA==").into(),
            ))
            .await
            .unwrap();
        assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
        assert!(timeout(Duration::from_secs(5), peer.requests.recv())
            .await
            .unwrap()
            .is_some());
    }

    #[cfg(target_os = "linux")]
    mod browser {
        use super::{Decision, Peer};
        use base64::{engine::general_purpose::STANDARD, Engine};
        use firmica_protocol::{Operation, ProtocolVersion};
        use serde_json::json;
        use std::{
            fs,
            io::Write,
            net::Ipv4Addr,
            path::Path,
            process::{Child, Command, Stdio},
            time::{Duration, Instant},
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            sync::{mpsc, oneshot},
        };

        struct Browser(Child);
        impl Drop for Browser {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires Node, Playwright Chromium/Firefox, OpenSSL and NSS certutil"]
        async fn protocol_41_in_chromium_and_firefox() {
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let evidence = root.join(".test-artifacts/protocol41");
            fs::create_dir_all(&evidence).unwrap();
            for browser in ["chromium", "firefox"] {
                let temporary = tempfile::tempdir().unwrap();
                let profile = temporary.path().join("firefox");
                fs::create_dir(&profile).unwrap();
                assert!(Command::new("certutil")
                    .args(["-N", "-d"])
                    .arg(format!("sql:{}", profile.display()))
                    .arg("--empty-password")
                    .status()
                    .unwrap()
                    .success());
                let http = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let origin = format!("http://{}", http.local_addr().unwrap());
                let mut peers = Vec::new();
                let mut workers = Vec::new();
                let mut cases = Vec::new();
                let mut releases = Vec::new();
                let mut pins = Vec::new();
                let outcomes = [
                    ("cancel", "err-11:=AF500001 - Operation cancelled by user"),
                    ("unsupported", "err-00:=AF600002 - Operation not supported"),
                    (
                        "parameters",
                        "err-00:=AF620016 - Invalid request parameters",
                    ),
                    ("failure", "err-00:=AF200115 - Signing failed"),
                    (
                        "abandoned",
                        "err-11:=AF500001 - Operation cancelled by user",
                    ),
                    ("signed", "-_8=|AQI="),
                ];
                for (index, (name, _)) in outcomes.iter().enumerate() {
                    let mut peer = Peer::configured("4.1", &origin).await;
                    let public = Command::new("openssl")
                        .args(["x509", "-pubkey", "-noout", "-in"])
                        .arg(&peer.certificate)
                        .output()
                        .unwrap();
                    assert!(public.status.success());
                    let mut process = Command::new("openssl")
                        .args(["pkey", "-pubin", "-outform", "DER"])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .spawn()
                        .unwrap();
                    process
                        .stdin
                        .take()
                        .unwrap()
                        .write_all(&public.stdout)
                        .unwrap();
                    let der = process.wait_with_output().unwrap();
                    assert!(der.status.success());
                    use sha2::{Digest, Sha256};
                    pins.push(STANDARD.encode(Sha256::digest(&der.stdout)));
                    // Trust is confined to this disposable NSS database.
                    assert!(Command::new("certutil")
                        .args(["-A", "-d"])
                        .arg(format!("sql:{}", profile.display()))
                        .args(["-n", &format!("synthetic-{index}"), "-t", "C,,", "-i"])
                        .arg(&peer.authority)
                        .status()
                        .unwrap()
                        .success());
                    cases.push(json!({"name":name,"endpoint":format!("wss://{}/",peer.address)}));
                    let (release, released) = oneshot::channel();
                    releases.push(Some(release));
                    let mut requests = std::mem::replace(&mut peer.requests, mpsc::channel(1).1);
                    workers.push(tokio::spawn(async move {
                        let pending = requests.recv().await.unwrap();
                        assert_eq!(
                            pending.request.version,
                            ProtocolVersion { major: 4, minor: 1 }
                        );
                        assert_eq!(pending.request.operation, Operation::Sign);
                        released.await.unwrap();
                        let decision = match index {
                            0 => Some(Decision::Reject),
                            1 => Some(Decision::Unsupported),
                            2 => Some(Decision::InvalidParameters),
                            3 => Some(Decision::Failed),
                            4 => None,
                            _ => Some(Decision::Signed(
                                firmica_protocol::signing::SignResponse::new(&[251, 255], &[1, 2])
                                    .unwrap(),
                            )),
                        };
                        if let Some(decision) = decision {
                            pending.reply.send(decision).unwrap();
                        }
                        requests
                    }));
                    peers.push(peer);
                }
                let service = tokio::spawn(async move {
                    loop {
                        let (mut socket, _) = http.accept().await.unwrap();
                        let mut request = [0u8; 4096];
                        let count = socket.read(&mut request).await.unwrap();
                        let route = std::str::from_utf8(&request[..count])
                            .unwrap()
                            .split_whitespace()
                            .nth(1)
                            .unwrap();
                        if let Some(index) = route.strip_prefix("/release/") {
                            releases[index.parse::<usize>().unwrap()]
                                .take()
                                .unwrap()
                                .send(())
                                .unwrap();
                        }
                        let body = "<!doctype html><title>Synthetic protocol conformance</title>";
                        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                    }
                });
                let config = temporary.path().join("browser.json");
                fs::write(
            &config,
            json!({"browser":browser,"origin":origin,"profile":profile,"pins":pins,"cases":cases})
                .to_string(),
        )
        .unwrap();
                let report = evidence.join(format!("{browser}.json"));
                let _ = fs::remove_file(&report);
                let log = fs::File::create(evidence.join(format!("{browser}.log"))).unwrap();
                let mut child = Browser(
                    Command::new("node")
                        .current_dir(&root)
                        .arg("tests/interop/protocol41.mjs")
                        .arg(config)
                        .arg(&report)
                        .stdout(log.try_clone().unwrap())
                        .stderr(log)
                        .spawn()
                        .unwrap(),
                );
                let deadline = Instant::now() + Duration::from_secs(90);
                let status = loop {
                    if let Some(status) = child.0.try_wait().unwrap() {
                        break status;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "browser timed out; see .test-artifacts/protocol41"
                    );
                    std::thread::sleep(Duration::from_millis(50));
                };
                assert!(
                    status.success(),
                    "{browser} failed ({status}); see .test-artifacts/protocol41"
                );
                let observed: serde_json::Value =
                    serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
                for (index, (name, expected)) in outcomes.iter().enumerate() {
                    let case = &observed["cases"][index];
                    assert_eq!(case["name"], *name);
                    assert_eq!(
                        case["initial"],
                        json!([
                            "OK",
                            "err-00:=AF620010 - Invalid WebSocket session",
                            "err-00:=AF600002 - Operation not supported",
                            "err-00:=AF620016 - Invalid request parameters",
                            "#wait",
                            "#wait"
                        ])
                    );
                    assert_eq!(case["reconnected"], json!(["OK", "#wait"]));
                    assert_eq!(case["result"], *expected);
                    assert_eq!(
                        case["consumed"],
                        json!([
                            "err-00:=AF600002 - Operation not supported",
                            "err-00:=AF600002 - Operation not supported"
                        ])
                    );
                }
                for worker in workers {
                    assert!(
                        worker.await.unwrap().try_recv().is_err(),
                        "replayed request reached the application"
                    );
                }
                service.abort();
                drop(peers);
            }
        }
    }
}
