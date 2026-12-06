use firmica_protocol::ProtocolRequest;

/// A final application response. Signing requires a separate frozen approval.
#[derive(Debug, Eq, PartialEq)]
pub enum ReviewOutcome {
    Rejected,
    Unsupported,
    /// Malformed operation-specific parameters.
    InvalidParameters,
    /// The requested local certificate store could not be opened.
    StoreUnavailable,
    /// The store opened but contained no eligible signing certificate.
    NoCertificates,
    /// Signing or key cleanup failed; no result may be delivered.
    Failed,
    /// Verified output released after explicit signing approval and key cleanup.
    Signed(firmica_protocol::signing::SignResponse),
    /// Public leaf certificate released after explicit user selection and consent,
    /// without invoking any private key.
    SelectedCertificate(firmica_protocol::signing::SelectCertResponse),
    /// Browser-supplied file saved locally after explicit review and destination choice.
    Saved,
    /// User-selected local file(s) loaded for `afirma://load` after explicit consent.
    Loaded(firmica_protocol::signing::LoadResponse),
    /// Local JSON batch result released after explicit approval and key cleanup.
    Batched(firmica_protocol::signing::BatchResponse),
}

/// An external review and an optional response path. No origin is authenticated by a URI.
pub struct IncomingReview {
    pub request: ProtocolRequest,
    /// Supplied by the trusted transport adapter after checking the browser
    /// origin and session. A direct invocation has no browser origin.
    pub browser_origin: Option<String>,
    /// The receiver owns this request's lifetime. Closing it invalidates the review;
    /// `None` leaves the lifetime under local UI control.
    pub reply: Option<async_channel::Sender<ReviewOutcome>>,
}

/// Bounded UI handoff, usable without a Dioxus or Tokio runtime.
#[derive(Clone)]
pub struct Inbox {
    pub sender: async_channel::Sender<IncomingReview>,
    pub receiver: async_channel::Receiver<IncomingReview>,
}

impl Default for Inbox {
    fn default() -> Self {
        let (sender, receiver) = async_channel::bounded(8);
        Self { sender, receiver }
    }
}
