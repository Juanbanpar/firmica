use firmica_protocol::ProtocolRequest;

/// Explicit review transitions survive window focus changes while the process lives.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReviewState {
    #[default]
    Idle,
    AwaitingConsent,
    Rejected,
    Unsupported,
    Expired,
}

/// One operation at a time. A new invocation cannot replace a pending review.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Review {
    request: Option<ProtocolRequest>,
    pub state: ReviewState,
}

impl Review {
    pub fn request(&self) -> Option<&ProtocolRequest> {
        self.request.as_ref()
    }

    /// Returns false when an operation is already awaiting a decision.
    pub fn receive(&mut self, request: ProtocolRequest) -> bool {
        if self.state == ReviewState::AwaitingConsent {
            return false;
        }
        self.request = Some(request);
        self.state = ReviewState::AwaitingConsent;
        true
    }

    /// Terminates the review and releases potentially sensitive request parameters.
    pub fn reject(&mut self) {
        if self.state == ReviewState::AwaitingConsent {
            self.state = ReviewState::Rejected;
            self.request = None;
        }
    }

    /// Marks a reviewed invocation as unsupported and releases its parameters.
    pub fn acknowledge(&mut self) {
        if self.state == ReviewState::AwaitingConsent {
            self.state = ReviewState::Unsupported;
            self.request = None;
        }
    }

    /// Invalidates a pending request whose owner has stopped accepting decisions.
    /// Terminal user decisions are preserved; request parameters are released.
    pub fn expire(&mut self) {
        if self.state == ReviewState::AwaitingConsent {
            self.state = ReviewState::Expired;
            self.request = None;
        }
    }
}
