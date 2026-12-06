use firmica_protocol::ProtocolRequest;
use std::io;
use thiserror::Error;
use tokio::sync::oneshot;
use tokio_rustls::rustls;
use tokio_tungstenite::tungstenite;

/// Application outcome for one authenticated request.
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    Reject,
    Unsupported,
    /// Invalid or unsupported request parameters.
    InvalidParameters,
    /// The requested local certificate store could not be opened.
    StoreUnavailable,
    /// The store opened but contained no eligible signing certificate.
    NoCertificates,
    /// Signing or key cleanup failed; no result may be delivered.
    Failed,
    /// A verified signature, released only after explicit approval and key cleanup.
    Signed(firmica_protocol::signing::SignResponse),
    /// A public leaf certificate, released only after explicit user selection and consent.
    SelectedCertificate(firmica_protocol::signing::SelectCertResponse),
    /// Browser-supplied file saved locally after explicit review and destination choice.
    Saved,
    /// User-selected local file(s) loaded for `afirma://load` after explicit consent.
    Loaded(firmica_protocol::signing::LoadResponse),
    /// Local JSON batch result released after explicit approval and key cleanup.
    Batched(firmica_protocol::signing::BatchResponse),
}

/// A bounded handoff to the application. Dropping the reply cancels the request.
pub struct PendingRequest {
    pub request: ProtocolRequest,
    /// Exact allowed Origin header of the connection carrying this authenticated
    /// request. This identifies a browser origin, not the remote operator.
    pub browser_origin: String,
    pub reply: oneshot::Sender<Decision>,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O failure")]
    Io(#[from] io::Error),
    #[error("invalid PEM file")]
    Pem(#[from] rustls::pki_types::pem::Error),
    #[error("TLS configuration failure")]
    Tls(#[from] rustls::Error),
    #[error("WebSocket failure")]
    WebSocket(#[from] tungstenite::Error),
    #[error("handshake or request timed out")]
    Timeout,
    #[error("at least one exact HTTP(S) browser origin is required")]
    Origin,
}
