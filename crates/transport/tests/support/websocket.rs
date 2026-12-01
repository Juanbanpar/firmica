use firmica_protocol::{ProtocolRequest, WebSocketBootstrap};
use firmica_transport::{load_tls, PendingRequest, Server};
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::TcpStream, sync::mpsc};
use tokio_rustls::{
    client::TlsStream,
    rustls::{
        self,
        pki_types::{pem::PemObject, CertificateDer},
    },
    TlsConnector,
};
use tokio_tungstenite::{client_async, tungstenite::client::IntoClientRequest, WebSocketStream};

pub const SESSION: &str = "0123456789abcdef";
pub const ORIGIN: &str = "https://example.invalid";
pub type Client = WebSocketStream<TlsStream<TcpStream>>;

pub struct Peer {
    pub address: SocketAddr,
    #[cfg(target_os = "linux")]
    pub certificate: std::path::PathBuf,
    #[cfg(target_os = "linux")]
    pub authority: std::path::PathBuf,
    _directory: tempfile::TempDir,
    client: Arc<rustls::ClientConfig>,
    pub requests: mpsc::Receiver<PendingRequest>,
    pub task: tokio::task::JoinHandle<()>,
}

impl Peer {
    pub async fn start() -> Self {
        Self::configured("4", ORIGIN).await
    }

    pub async fn configured(version: &str, origin: &str) -> Self {
        Self::with_origins(version, 4, &[origin]).await
    }

    pub async fn with_origins(version: &str, jvc: u8, origins: &[&str]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let (certificate, key, authority) =
            super::tls::ephemeral_tls(directory.path(), "IP:127.0.0.1");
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
        let mut bootstrap = WebSocketBootstrap::from_request(
            &ProtocolRequest::parse(&format!(
                "afirma://websocket?v={version}&jvc={jvc}&ports=49152&idsession={SESSION}"
            ))
            .unwrap(),
        )
        .unwrap();
        // Bind an ephemeral loopback port through the production server API.
        bootstrap.ports = vec![0];
        let server = Server::bind_origins(
            bootstrap,
            tls,
            origins.iter().map(|origin| (*origin).to_owned()).collect(),
        )
        .await
        .unwrap();
        let address = server.local_addr().unwrap();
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

    pub async fn connect(&self) -> Client {
        self.connect_with_origins(&[ORIGIN]).await.unwrap()
    }

    pub async fn connect_with_origins(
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
