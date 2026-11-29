use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Instant,
};

pub(super) struct RequestGate {
    pub(super) id: i64,
    pub(super) deadline: Instant,
    pub(super) cancelled: Arc<AtomicBool>,
}

impl RequestGate {
    pub(super) fn accepts(&self, id: i64) -> bool {
        self.id == id && Instant::now() < self.deadline && !self.cancelled.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn callbacks_require_the_current_request_and_active_approval() {
        let mut request = RequestGate {
            id: 42,
            deadline: Instant::now() + Duration::from_secs(30),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        assert!(request.accepts(42));
        assert!(!request.accepts(41));
        request.cancelled.store(true, Ordering::Release);
        assert!(!request.accepts(42));
        request.cancelled.store(false, Ordering::Release);
        request.deadline = Instant::now();
        assert!(!request.accepts(42));
    }
}
