//! Read-only external PDF viewer launcher for accessibility and long-document reading.
//!
//! On desktop hosts, writes an immutable private (`0o600`, read-only) temporary copy
//! and delegates to the OS default handler (`xdg-open` / `open` / `cmd /C start`).
//! On Web (`wasm32`), opens a `Blob` (`application/pdf`) in a new browser tab and
//! schedules object-URL revocation. Firmica always retains and signs the immutable
//! in-memory bytes and never re-reads the temporary preview file.

use std::sync::OnceLock;

/// Platform callback registered by mobile hosts (Android/iOS) to open a read-only
/// PDF preview in the OS viewer (`ACTION_VIEW` / `UIDocumentInteractionController`).
pub type ExternalPdfOpener = fn(&[u8], &str) -> Result<(), &'static str>;

static CUSTOM_OPENER: OnceLock<ExternalPdfOpener> = OnceLock::new();

/// Register a platform-specific external PDF viewer callback (used by Android and iOS).
pub fn register_external_pdf_opener(opener: ExternalPdfOpener) {
    let _ = CUSTOM_OPENER.set(opener);
}

/// Report whether the current target supports opening a PDF in an external viewer.
pub(super) fn supports_external_viewer() -> bool {
    CUSTOM_OPENER.get().is_some()
        || cfg!(any(
            target_arch = "wasm32",
            all(
                not(target_os = "android"),
                not(target_os = "ios"),
                any(target_os = "linux", target_os = "macos", windows)
            )
        ))
}

/// Open a read-only PDF preview in the platform's external viewer.
pub(super) fn open_pdf_externally(bytes: &[u8], display_name: &str) -> Result<(), &'static str> {
    if let Some(opener) = CUSTOM_OPENER.get() {
        return opener(bytes, display_name);
    }
    open_pdf_platform_default(bytes, display_name)
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios"),
    any(target_os = "linux", target_os = "macos", windows)
))]
fn open_pdf_platform_default(bytes: &[u8], display_name: &str) -> Result<(), &'static str> {
    let path = write_readonly_preview_copy(bytes, display_name)?;
    launch_os_viewer(&path)
}

#[cfg(target_arch = "wasm32")]
fn open_pdf_platform_default(bytes: &[u8], _display_name: &str) -> Result<(), &'static str> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let encoded = STANDARD.encode(bytes);
    let script = r#"
        const b64 = await dioxus.recv();
        const bin = atob(b64);
        const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
        const url = URL.createObjectURL(new Blob([buf], { type: "application/pdf" }));
        window.open(url, "_blank", "noopener,noreferrer");
        setTimeout(() => URL.revokeObjectURL(url), 60000);
    "#;
    let eval = dioxus::document::eval(script);
    eval.send(encoded).map_err(|_| "open-failed")
}

#[cfg(not(any(
    target_arch = "wasm32",
    all(
        not(target_os = "android"),
        not(target_os = "ios"),
        any(target_os = "linux", target_os = "macos", windows)
    )
)))]
fn open_pdf_platform_default(_bytes: &[u8], _display_name: &str) -> Result<(), &'static str> {
    Err("unsupported")
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios"),
    any(target_os = "linux", target_os = "macos", windows)
))]
fn sanitize_stem(name: &str) -> String {
    let base = std::path::Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("document");
    let cleaned: String = base
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
        .take(40)
        .collect();
    if cleaned.is_empty() {
        "document".to_owned()
    } else {
        cleaned
    }
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios"),
    any(target_os = "linux", target_os = "macos", windows)
))]
fn write_readonly_preview_copy(
    bytes: &[u8],
    display_name: &str,
) -> Result<std::path::PathBuf, &'static str> {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    let dir = preview_temp_dir()?;
    let stem = sanitize_stem(display_name);
    let pid = std::process::id();

    for _ in 0..16 {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{stem}-{pid}-{seq}.pdf"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                file.write_all(bytes).map_err(|_| "write-failed")?;
                file.flush().map_err(|_| "write-failed")?;
                drop(file);
                if let Ok(mut perms) = fs::metadata(&path).map(|m| m.permissions()) {
                    perms.set_readonly(true);
                    let _ = fs::set_permissions(&path, perms);
                }
                return Ok(path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("write-failed"),
        }
    }
    Err("write-failed")
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios"),
    any(target_os = "linux", target_os = "macos", windows)
))]
fn preview_temp_dir() -> Result<std::path::PathBuf, &'static str> {
    use std::fs;
    #[cfg(unix)]
    let name = {
        // Partition temp preview directory per user on multi-user systems.
        let pid = std::process::id();
        format!("firmica-preview-{pid}")
    };
    #[cfg(windows)]
    let name = format!("firmica-preview-{}", std::process::id());

    let dir = std::env::temp_dir().join(name);
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("unsafe-temp-dir");
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&dir).map_err(|_| "create-dir-failed")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                    .map_err(|_| "chmod-failed")?;
            }
        }
        Err(_) => return Err("temp-dir-failed"),
    }
    Ok(dir)
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios"),
    any(target_os = "linux", target_os = "macos", windows)
))]
fn launch_os_viewer(path: &std::path::Path) -> Result<(), &'static str> {
    use std::process::{Command, Stdio};

    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(path);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(path);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", "start", ""]).arg(path);
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|_| "launch-failed")
}

#[cfg(all(
    test,
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios"),
    any(target_os = "linux", target_os = "macos", windows)
))]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_untrusted_filenames_and_creates_readonly_copy() {
        assert_eq!(sanitize_stem("../../etc/passwd.pdf"), "passwd");
        assert_eq!(
            sanitize_stem("Contrato 2026 (final).pdf"),
            "Contrato2026final"
        );
        assert_eq!(sanitize_stem("..."), "document");

        let path = write_readonly_preview_copy(b"%PDF-1.4\n", "../report.pdf").unwrap();
        assert!(path.is_file());
        assert_eq!(path.extension().and_then(|e| e.to_str()), Some("pdf"));
        let meta = std::fs::metadata(&path).unwrap();
        assert!(meta.permissions().readonly());
        assert_eq!(std::fs::read(&path).unwrap(), b"%PDF-1.4\n");

        // Cleanup temporary test file.
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(&path, perms);
        let _ = std::fs::remove_file(&path);
    }
}
