use crate::WorkerError;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(crate) struct Deadline<'a> {
    until: Instant,
    cancelled: &'a dyn Fn() -> bool,
}

impl<'a> Deadline<'a> {
    pub(crate) fn new(timeout: Duration, cancelled: &'a dyn Fn() -> bool) -> Self {
        Self {
            until: Instant::now() + timeout,
            cancelled,
        }
    }

    pub(crate) fn remaining(self) -> Result<Duration, WorkerError> {
        if (self.cancelled)() {
            return Err(WorkerError::Cancelled);
        }
        self.until
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(WorkerError::TimedOut)
    }

    pub(crate) fn poll_interval(self) -> Result<Duration, WorkerError> {
        Ok(self.remaining()?.min(Duration::from_millis(20)))
    }
}
