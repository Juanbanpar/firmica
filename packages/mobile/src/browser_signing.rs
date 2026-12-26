use firmica_protocol::{
    mobile::{MobileInvocation, SessionId, SigningPayload},
    ProtocolRequest,
};
use firmica_transport::mobile::{EndpointPair, MobileSession, SESSION_LIFETIME};
#[cfg(any(target_os = "android", target_os = "ios"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::VecDeque,
    sync::{Mutex, OnceLock},
    time::Instant,
};
use tokio::sync::Notify;

static INBOX: OnceLock<Inbox> = OnceLock::new();
#[cfg(any(target_os = "android", target_os = "ios"))]
static FOREGROUND: AtomicBool = AtomicBool::new(true);
#[cfg(any(target_os = "android", target_os = "ios"))]
static RESUMED: Notify = Notify::const_new();
const RECENT_LIMIT: usize = 64;

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) fn foreground(active: bool) {
    FOREGROUND.store(active, Ordering::Release);
    if active {
        RESUMED.notify_one();
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) async fn wait_for_foreground(deadline: tokio::time::Instant) -> bool {
    tokio::time::timeout_at(deadline, async {
        while !FOREGROUND.load(Ordering::Acquire) {
            RESUMED.notified().await;
        }
    })
    .await
    .is_ok()
}

#[derive(Default)]
struct Inbox {
    state: Mutex<State>,
    available: Notify,
    route_requested: Notify,
}

#[derive(Default)]
struct State {
    pending: Option<(MobileInvocation, Instant)>,
    active: bool,
    local: bool,
    seen: VecDeque<(SessionId, Instant)>,
}

pub(crate) fn receive(request: ProtocolRequest) -> bool {
    let received = Instant::now();
    let Ok(invocation) = MobileInvocation::decode(request) else {
        return false;
    };
    let inbox = INBOX.get_or_init(Default::default);
    let mut state = inbox.state.lock().unwrap();
    state
        .seen
        .retain(|(_, start)| start.elapsed() < SESSION_LIFETIME);
    if state.local
        || state.active
        || state
            .pending
            .as_ref()
            .is_some_and(|(_, start)| start.elapsed() < SESSION_LIFETIME)
        || state.seen.len() == RECENT_LIMIT
        || state
            .seen
            .iter()
            .any(|(session, _)| session == invocation.session())
    {
        return false;
    }
    state
        .seen
        .push_back((invocation.session().clone(), received));
    state.pending = Some((invocation, received));
    inbox.available.notify_one();
    inbox.route_requested.notify_one();
    true
}

/// Reserve the signing UI while a local document is being selected or reviewed.
#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) struct LocalDraft;

#[cfg(any(target_os = "android", target_os = "ios"))]
impl LocalDraft {
    pub(crate) fn begin() -> Option<Self> {
        let inbox = INBOX.get_or_init(Default::default);
        let mut state = inbox.state.lock().ok()?;
        if state.local
            || state.active
            || state
                .pending
                .as_ref()
                .is_some_and(|(_, received)| received.elapsed() < SESSION_LIFETIME)
        {
            return None;
        }
        state.local = true;
        Some(Self)
    }

    pub(crate) fn active() -> bool {
        INBOX
            .get()
            .is_some_and(|inbox| inbox.state.lock().map_or(true, |state| state.local))
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
impl Drop for LocalDraft {
    fn drop(&mut self) {
        if let Some(inbox) = INBOX.get() {
            if let Ok(mut state) = inbox.state.lock() {
                state.local = false;
            }
        }
    }
}

pub(crate) struct Pending {
    pub(crate) invocation: MobileInvocation,
    pub(crate) received: Instant,
    lease: Lease,
}

/// Prevent a new invocation from replacing this operation while it is visible.
pub(crate) struct Lease;

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(inbox) = INBOX.get() {
            if let Ok(mut state) = inbox.state.lock() {
                state.active = false;
            }
        }
    }
}

impl Pending {
    #[allow(dead_code)]
    pub(crate) fn authorize(
        self,
    ) -> Result<(MobileSession, Lease), firmica_transport::mobile::Error> {
        self.authorize_with_proxy(None)
    }

    pub(crate) fn authorize_with_proxy(
        self,
        proxy: Option<firmica_transport::ProxyConfig>,
    ) -> Result<(MobileSession, Lease), firmica_transport::mobile::Error> {
        let storage = self.invocation.storage().clone();
        let endpoints = match self.invocation.payload() {
            SigningPayload::Inline(_) => EndpointPair::storage_only(storage),
            SigningPayload::Indirect(source) => {
                EndpointPair::new(storage, source.servlet().clone())
            }
        };
        let session =
            MobileSession::authorize(self.invocation, &endpoints, self.received)?.with_proxy(proxy);
        Ok((session, self.lease))
    }
}

// The layout routes to Home without taking the request from its review component.
pub(crate) async fn wait_for_pending() {
    let inbox = INBOX.get_or_init(Default::default);
    loop {
        if inbox
            .state
            .lock()
            .unwrap()
            .pending
            .as_ref()
            .is_some_and(|(_, received)| received.elapsed() < SESSION_LIFETIME)
        {
            return;
        }
        inbox.route_requested.notified().await;
    }
}

pub(crate) async fn next() -> Pending {
    let inbox = INBOX.get_or_init(Default::default);
    loop {
        {
            let mut state = inbox.state.lock().unwrap();
            if let Some((invocation, received)) = state.pending.take() {
                if received.elapsed() < SESSION_LIFETIME {
                    state.active = true;
                    return Pending {
                        invocation,
                        received,
                        lease: Lease,
                    };
                }
            }
        }
        inbox.available.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invocation(session: &str) -> ProtocolRequest {
        let endpoint = "https%3A%2F%2Fsignature.example%2Fstore";
        let cipher = "eyJhbGdvIjoiQUVTIiwia2V5IjoiQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQT0iLCJpdiI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUE9PSJ9";
        ProtocolRequest::parse(&format!("afirma://sign?op=sign&ver=4&jvc=4&id={session}&cipher={cipher}&stservlet={endpoint}&format=CAdES&algorithm=SHA256withRSA&dat=YQ%3D%3D")).unwrap()
    }

    #[tokio::test]
    async fn pending_and_active_invocations_are_exclusive_and_recent_sessions_cannot_replay() {
        let first = invocation("first");
        let second = invocation("second");
        assert!(receive(first.clone()));
        assert!(!receive(second.clone()));
        tokio::time::timeout(std::time::Duration::from_secs(1), wait_for_pending())
            .await
            .expect("the route can detect a pending invocation without taking it");
        let pending = next().await;
        assert!(pending.received.elapsed() < SESSION_LIFETIME);
        let (session, lease) = pending.authorize().unwrap();
        assert_eq!(session.invocation().session().as_str(), "first");
        assert!(!receive(second.clone()));
        drop(lease);

        assert!(!receive(first));
        assert!(receive(second));
        assert_eq!(next().await.invocation.session().as_str(), "second");
    }
}
