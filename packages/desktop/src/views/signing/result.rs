use crate::{signing, Route};
use dioxus::{prelude::*, router::Navigator};
use secrecy::ExposeSecretMut;
use std::path::{Path, PathBuf};
use ui::{tr, Alert, AlertVariant, AppIcon, Button, ButtonSize, ButtonVariant, Card, Icon};

fn spawn_open(path: PathBuf, mut error: Signal<bool>) {
    spawn(async move {
        let ok = tokio::task::spawn_blocking(move || open_copy(&path))
            .await
            .unwrap_or(false);
        error.set(!ok);
    });
}

fn spawn_verify(
    path: PathBuf,
    mut input: Signal<Option<ui::SelectedDocument>>,
    navigator: Navigator,
    mut error: Signal<bool>,
) {
    spawn(async move {
        let result = tokio::task::spawn_blocking(move || {
            let name = path.file_name()?.to_string_lossy().into_owned();
            let limit = firmica_core::verification::MAX_SIGNED_DOCUMENT_BYTES;
            let mut bytes = signing::read_bounded(&path, limit).ok()?;
            Some(ui::SelectedDocument::new(
                name,
                std::mem::take(bytes.expose_secret_mut()),
            ))
        })
        .await
        .ok()
        .flatten();
        if let Some(document) = result {
            input.set(Some(document));
            navigator.push(Route::Verify {});
        } else {
            error.set(true);
        }
    });
}

#[component]
pub(super) fn SavedResult(
    es: bool,
    paths: Vec<PathBuf>,
    on_reset: EventHandler<MouseEvent>,
) -> Element {
    let navigator = use_navigator();
    let input = ui::use_verification_input();
    let error = use_signal(|| false);
    if paths.len() == 1 {
        let path = paths[0].clone();
        let output = path.to_string_lossy().into_owned();
        let open_path = path.clone();
        return rsx! {
            ui::SigningResult { es, output, on_reset, action_error: error(),
                on_open: move |_| spawn_open(open_path.clone(), error),
                on_verify: move |_| spawn_verify(path.clone(), input, navigator, error),
            }
        };
    }

    let count = paths.len();
    let folder = paths
        .first()
        .and_then(|path| path.parent())
        .map(Path::to_path_buf);
    let folder_display = folder
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned());
    rsx! {
        Card { class: "result-card result-batch-card".to_owned(),
            span { class: "entry-icon", AppIcon { icon: Icon::Done } }
            h2 { role: "status",
                if es {
                    "{count} documentos firmados"
                } else {
                    "{count} documents signed"
                }
            }
            if let Some(folder_text) = folder_display {
                p { class: "wrap-value supporting-text", "{folder_text}" }
            }
            ul { class: "doc-queue-list", role: "list",
                aria_label: tr(es, "Documentos firmados", "Signed documents"),
                for (idx, path) in paths.into_iter().enumerate() {
                    {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| path.to_string_lossy().into_owned());
                        let open_path = path.clone();
                        let verify_path = path;
                        rsx! {
                            li { key: "saved-{idx}", class: "doc-queue-item",
                                span { class: "doc-queue-index", "{idx + 1}" }
                                span { class: "doc-queue-meta",
                                    span { class: "doc-queue-name", title: "{name}", "{name}" }
                                }
                                span { class: "doc-queue-actions",
                                    Button {
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Small,
                                        onclick: move |_| spawn_open(open_path.clone(), error),
                                        {tr(es, "Abrir", "Open")}
                                    }
                                    Button {
                                        variant: ButtonVariant::Secondary,
                                        size: ButtonSize::Small,
                                        onclick: move |_| spawn_verify(verify_path.clone(), input, navigator, error),
                                        {tr(es, "Verificar", "Verify")}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            div { class: "actions",
                if let Some(folder_path) = folder {
                    Button {
                        onclick: move |_| spawn_open(folder_path.clone(), error),
                        {tr(es, "Abrir carpeta", "Open folder")}
                    }
                }
                Button { variant: ButtonVariant::Primary, onclick: on_reset, "data-native-back": "true",
                    {tr(es, "Firmar otros", "Sign more")}
                }
            }
            if error() {
                Alert { variant: AlertVariant::Destructive,
                    {tr(es, "No se pudo abrir el elemento seleccionado.", "Could not open the selected item.")}
                }
            }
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
