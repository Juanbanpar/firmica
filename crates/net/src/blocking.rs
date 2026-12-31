//! Safe synchronous-to-async Tokio bridge helpers for `firmica-net`.
//!
//! Avoids panicking when a `*_blocking` helper is invoked from inside an active
//! Tokio runtime (whether multi-thread worker, `spawn_blocking`, or `current_thread`):
//! - Inside a multi-thread runtime: reuses the active runtime via `block_in_place`.
//! - Inside a `current_thread` runtime (e.g. `#[tokio::test]`): runs on an isolated
//!   scoped OS thread with its own lightweight runtime so it never panics.
//! - Outside any Tokio runtime: runs a minimal `current_thread` runtime directly.

use std::future::Future;

/// Execute an async network future synchronously without panicking inside an
/// existing Tokio runtime.
pub(crate) fn block_on_safe<F, T, E>(
    fut: F,
    on_runtime_error: impl Fn() -> E + Send + Sync,
) -> Result<T, E>
where
    F: Future<Output = Result<T, E>> + Send,
    T: Send,
    E: Send,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => match handle.runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| handle.block_on(fut))
            }
            _ => {
                let err_fn = &on_runtime_error;
                std::thread::scope(|scope| {
                    scope
                        .spawn(move || {
                            let rt = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .map_err(|_| err_fn())?;
                            rt.block_on(fut)
                        })
                        .join()
                        .unwrap_or_else(|_| Err(on_runtime_error()))
                })
            }
        },
        Err(_) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| on_runtime_error())?;
            rt.block_on(fut)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn works_outside_tokio_runtime() {
        let out: Result<u32, ()> = block_on_safe(async { Ok(42) }, || ());
        assert_eq!(out, Ok(42));
    }

    #[tokio::test]
    async fn works_inside_current_thread_runtime_without_panicking() {
        let value = 7u32;
        let out: Result<u32, ()> = block_on_safe(async { Ok(value * 6) }, || ());
        assert_eq!(out, Ok(42));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn works_inside_multi_thread_runtime_without_panicking() {
        let out: Result<u32, ()> = block_on_safe(async { Ok(99) }, || ());
        assert_eq!(out, Ok(99));
    }
}
