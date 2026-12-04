use crate::{signing, Route};
use dioxus::prelude::*;
use secrecy::ExposeSecretMut;
use std::path::{Path, PathBuf};

#[component]
pub(super) fn SavedResult(es: bool, path: PathBuf, on_reset: EventHandler<MouseEvent>) -> Element {
    let navigator = use_navigator();
    let mut input = ui::use_verification_input();
    let mut error = use_signal(|| false);
    let output = path.to_string_lossy().into_owned();
    let open = path.clone();
    rsx! {
        ui::SigningResult { es, output, on_reset, action_error: error(),
            on_open: move |_| {
                let path = open.clone();
                async move {
                    error.set(!tokio::task::spawn_blocking(move || open_copy(&path)).await.unwrap_or(false));
                }
            },
            on_verify: move |_| {
                let path = path.clone();
                async move {
                    let result = tokio::task::spawn_blocking(move || {
                        let name = path.file_name()?.to_string_lossy().into_owned();
                        let limit = firmica_core::verification::MAX_SIGNED_DOCUMENT_BYTES;
                        let mut bytes = signing::read_bounded(&path, limit).ok()?;
                        Some(ui::SelectedDocument::new(name, std::mem::take(bytes.expose_secret_mut())))
                    }).await.ok().flatten();
                    if let Some(document) = result {
                        input.set(Some(document));
                        navigator.push(Route::Verify {});
                    } else {
                        error.set(true);
                    }
                }
            },
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_copy(path: &Path) -> bool {
    let program = if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else {
        "xdg-open"
    };
    std::process::Command::new(program)
        .arg(path)
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(windows)]
fn open_copy(path: &Path) -> bool {
    use std::{os::windows::ffi::OsStrExt, ptr::null_mut};
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
    let filename: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        ShellExecuteW(
            null_mut(),
            std::ptr::null(),
            filename.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        ) as usize
            > 32
    }
}
