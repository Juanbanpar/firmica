use super::Decision;
use firmica_protocol::{parse_query, WebSocketBootstrap};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::sync::oneshot;

/// Maximum sequential operations permitted on a single authenticated bootstrap session.
pub(super) const MAX_OPERATIONS: usize = 32;

/// One bootstrap permits bounded sequential reviewed operations, at most one
/// in-flight at a time, pinned to the first authenticated browser origin.
pub(super) struct Session {
    pub(super) bootstrap: WebSocketBootstrap,
    pub(super) in_flight: bool,
    pub(super) operations: usize,
    pub(super) result: Option<oneshot::Receiver<Decision>>,
    origin: Option<String>,
    busy: Arc<AtomicBool>,
}

impl Session {
    pub(super) fn new(bootstrap: WebSocketBootstrap, busy: Arc<AtomicBool>) -> Self {
        Self {
            bootstrap,
            in_flight: false,
            operations: 0,
            result: None,
            origin: None,
            busy,
        }
    }

    pub(super) fn can_admit(&self) -> bool {
        !self.in_flight && self.result.is_none() && self.operations < MAX_OPERATIONS
    }

    pub(super) fn begin_operation(&mut self, async_result: Option<oneshot::Receiver<Decision>>) {
        self.in_flight = true;
        self.operations += 1;
        self.result = async_result;
        self.busy.store(true, Ordering::Release);
    }

    pub(super) fn finish_operation(&mut self) {
        self.in_flight = false;
        self.result = None;
        self.busy.store(false, Ordering::Release);
    }

    pub(super) fn accept_origin(&mut self, origin: &str) -> bool {
        self.origin.get_or_insert_with(|| origin.to_owned()) == origin
    }

    pub(super) fn authenticated(&self, message: &str) -> bool {
        if let Some(value) = message.strip_prefix("echo=-idsession=") {
            return value.strip_suffix("@EOF") == Some(self.bootstrap.session());
        }
        let Some((operation, query)) = message.split_once('?') else {
            return false;
        };
        parse_query(query).is_ok_and(|fields| {
            (operation != "getresult" || fields.len() == 1)
                && fields.get("idsession").map(String::as_str) == Some(self.bootstrap.session())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_protocol::ProtocolRequest;

    #[test]
    fn session_authentication_uses_exact_fields() {
        let request =
            ProtocolRequest::parse("afirma://websocket?v=4&ports=49152&idsession=0123456789abcdef")
                .unwrap();
        let state = Session::new(
            WebSocketBootstrap::from_request(&request).unwrap(),
            Arc::new(AtomicBool::new(false)),
        );
        for text in [
            "echo=-idsession=0123456789abcdef@EOF",
            "getresult?idsession=0123456789abcdef",
            "afirma://sign?idsession=0123456789abcdef&dat=YWJj",
        ] {
            assert!(state.authenticated(text));
        }
        for text in [
            "echo=garbageidsession=0123456789abcdef@EOF",
            "echo=-idsession=wrong?idsession=0123456789abcdef",
            "afirma://sign?dat=idsession=0123456789abcdef",
            "afirma://sign?idsession=0123456789abcdef&idsession=attacker",
            "getresult?idsession=0123456789abcdefsuffix",
            "getresult?idsession=wrong",
            "getresult?idsession=0123456789abcdef&extra=unexpected",
        ] {
            assert!(!state.authenticated(text));
        }
    }
}
