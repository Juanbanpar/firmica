//! Cross-platform runtime helpers so shared UI code runs identically on native
//! Desktop/Mobile and `wasm32-unknown-unknown` without OS-thread or clock panics.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Current Unix timestamp in milliseconds (safe on native and `wasm32`).
pub(crate) fn now_unix_millis() -> u128 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now().max(0.0) as u128
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    }
}

/// Current Unix timestamp in whole seconds (safe on native and `wasm32`).
pub(crate) fn now_unix_secs() -> u64 {
    (now_unix_millis() / 1_000) as u64
}

/// Current [`SystemTime`] (safe on native and `wasm32`).
#[cfg(feature = "verification")]
pub(crate) fn now_system_time() -> SystemTime {
    #[cfg(target_arch = "wasm32")]
    {
        UNIX_EPOCH + Duration::from_millis(now_unix_millis() as u64)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = Duration::ZERO;
        let _ = UNIX_EPOCH;
        SystemTime::now()
    }
}

/// Run a CPU-intensive computation off the UI thread on native targets, or
/// execute it safely on `wasm32-unknown-unknown` without spawning an OS thread.
#[cfg(feature = "verification")]
pub(crate) fn spawn_compute<T, F>(name: &str, work: F) -> Result<async_channel::Receiver<T>, ()>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (send, receive) = async_channel::bounded(1);
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::thread::Builder::new()
            .name(name.to_owned())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let _ = send.try_send(work());
            })
            .map_err(|_| ())?;
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = name;
        let _ = send.try_send(work());
    }
    Ok(receive)
}
