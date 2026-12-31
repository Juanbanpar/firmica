//! Safe synchronous-to-async Tokio bridge helpers for `firmica-net`.
//!
//! Reuses a single lazily initialized multi-thread Tokio runtime across blocking
//! calls so repeated `*_blocking` requests never spawn and tear down a fresh
//! reactor per call, while avoiding panics when invoked from inside an active
//! Tokio runtime:
//! - Inside a multi-thread runtime: reuses the active runtime via `block_in_place`.
//! - Inside a `current_thread` runtime (e.g. `#[tokio::test]`): runs `shared.block_on`
//!   on a scoped OS thread so the calling `current_thread` reactor never panics.
//! - Outside any Tokio runtime: runs directly on the shared lazy runtime.

use std::{future::Future, sync::OnceLock};

static SHARED_RUNTIME: OnceLock<Result<tokio::runtime::Runtime, ()>> = OnceLock::new();

fn shared_runtime() -> Result<&'static tokio::runtime::Runtime, ()> {
    SHARED_RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("firmica-net-io")
                .enable_all()
                .build()
                .map_err(|_| ())
        })
        .as_ref()
        .map_err(|_| ())
}

/// Execute an async network future synchronously without panicking inside an
/// existing Tokio runtime, reusing a shared lazy Tokio runtime across calls.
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
                            let rt = shared_runtime().map_err(|_| err_fn())?;
                            rt.block_on(fut)
                        })
                        .join()
                        .unwrap_or_else(|_| Err(on_runtime_error()))
                })
            }
        },
        Err(_) => {
            let rt = shared_runtime().map_err(|_| on_runtime_error())?;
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
        // Repeated call reuses the same shared runtime.
        let out2: Result<u32, ()> = block_on_safe(async { Ok(43) }, || ());
        assert_eq!(out2, Ok(43));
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
