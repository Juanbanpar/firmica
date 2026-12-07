//! Inspection and per-user registration of the `afirma://` URI scheme handler.

#[cfg(any(target_os = "linux", windows))]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", windows))]
use std::process::Command;

/// Observed `afirma://` default URL-scheme handler state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HandlerState {
    /// Firmica is registered as the active `afirma://` handler.
    FirmicaActive,
    /// Another application (such as AutoFirma) currently handles `afirma://`.
    OtherHandler(String),
    /// No `afirma://` handler is registered for the current user.
    NotRegistered,
    /// Handler status could not be queried in this environment.
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandlerError {
    NotSupported,
    DesktopEntryMissing,
    Failed,
}

/// Inspect the current `afirma://` URI handler registration.
pub fn inspect() -> HandlerState {
    #[cfg(target_os = "linux")]
    {
        linux::inspect()
    }
    #[cfg(windows)]
    {
        windows::inspect()
    }
    #[cfg(target_os = "macos")]
    {
        macos::inspect()
    }
}

/// Attempt to register Firmica as the per-user `afirma://` handler without
/// overwriting another application's system-wide handler unsafely.
pub fn set_default() -> Result<HandlerState, HandlerError> {
    #[cfg(target_os = "linux")]
    {
        linux::set_default()
    }
    #[cfg(windows)]
    {
        windows::set_default()
    }
    #[cfg(target_os = "macos")]
    {
        Err(HandlerError::NotSupported)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs,
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        path::Path,
    };

    const XDG_MIME_PATHS: &[&str] = &["/usr/bin/xdg-mime", "/bin/xdg-mime"];
    const UPDATE_DESKTOP_DB_PATHS: &[&str] = &[
        "/usr/bin/update-desktop-database",
        "/bin/update-desktop-database",
    ];
    const DESKTOP_ID: &str = "firmica.desktop";

    fn find_xdg_mime() -> Option<PathBuf> {
        XDG_MIME_PATHS
            .iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
    }

    fn find_update_desktop_database() -> Option<PathBuf> {
        UPDATE_DESKTOP_DB_PATHS
            .iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
    }

    fn user_applications_dir() -> Option<PathBuf> {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            return Some(xdg.join("applications"));
        }
        std::env::home_dir().map(|home| home.join(".local/share/applications"))
    }

    fn has_desktop_entry() -> bool {
        if Path::new("/usr/share/applications/firmica.desktop").is_file()
            || Path::new("/usr/local/share/applications/firmica.desktop").is_file()
        {
            return true;
        }
        user_applications_dir()
            .map(|dir| dir.join(DESKTOP_ID))
            .is_some_and(|path| path.is_file())
    }

    fn escape_desktop_exec_arg(raw: &str) -> Option<String> {
        if raw.is_empty() || raw.chars().any(char::is_control) {
            return None;
        }
        let needs_quoting = raw.chars().any(|ch| {
            matches!(
                ch,
                ' ' | '\t'
                    | '"'
                    | '\''
                    | '\\'
                    | '>'
                    | '<'
                    | '~'
                    | '|'
                    | '&'
                    | ';'
                    | '$'
                    | '*'
                    | '?'
                    | '#'
                    | '('
                    | ')'
                    | '`'
                    | '='
            )
        });
        // Escape '%' as '%%' first so Exec field codes are never injected by a path.
        let pct_escaped = raw.replace('%', "%%");
        if !needs_quoting {
            return Some(pct_escaped);
        }
        let mut quoted = String::with_capacity(pct_escaped.len() + 2);
        quoted.push('"');
        for ch in pct_escaped.chars() {
            if matches!(ch, '"' | '`' | '$' | '\\') {
                quoted.push('\\');
            }
            quoted.push(ch);
        }
        quoted.push('"');
        Some(quoted)
    }

    fn format_desktop_entry(exe: &Path) -> Option<String> {
        let raw = exe.to_str()?;
        let escaped = escape_desktop_exec_arg(raw)?;
        Some(format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=Firmica\n\
             Comment=Electronic signature client for AutoFirma integrations\n\
             Exec={escaped} %u\n\
             Terminal=false\n\
             Categories=Office;Utility;\n\
             MimeType=x-scheme-handler/afirma;\n\
             StartupWMClass=firmica\n"
        ))
    }

    fn write_user_desktop_entry(dir: &Path, exe: &Path) -> Result<PathBuf, HandlerError> {
        let content = format_desktop_entry(exe).ok_or(HandlerError::Failed)?;
        if let Ok(meta) = fs::symlink_metadata(dir) {
            if !meta.is_dir() {
                return Err(HandlerError::Failed);
            }
        } else {
            fs::create_dir_all(dir).map_err(|_| HandlerError::Failed)?;
        }
        let target = dir.join(DESKTOP_ID);
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(HandlerError::Failed);
            }
        }
        let tmp = dir.join(format!(".{DESKTOP_ID}.{}.tmp", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp)
            .map_err(|_| HandlerError::Failed)?;
        if file
            .write_all(content.as_bytes())
            .and_then(|()| file.sync_all())
            .is_err()
        {
            let _ = fs::remove_file(&tmp);
            return Err(HandlerError::Failed);
        }
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
        if fs::rename(&tmp, &target).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(HandlerError::Failed);
        }
        Ok(target)
    }

    pub(super) fn parse_query_output(stdout: &str) -> HandlerState {
        let trimmed = stdout.trim();
        if trimmed.is_empty() {
            HandlerState::NotRegistered
        } else if trimmed == DESKTOP_ID {
            HandlerState::FirmicaActive
        } else {
            HandlerState::OtherHandler(trimmed.to_owned())
        }
    }

    pub(super) fn inspect() -> HandlerState {
        let Some(xdg_mime) = find_xdg_mime() else {
            return HandlerState::Unavailable;
        };
        let Ok(output) = Command::new(xdg_mime)
            .args(["query", "default", "x-scheme-handler/afirma"])
            .output()
        else {
            return HandlerState::Unavailable;
        };
        if !output.status.success() {
            return HandlerState::Unavailable;
        }
        parse_query_output(&String::from_utf8_lossy(&output.stdout))
    }

    pub(super) fn set_default() -> Result<HandlerState, HandlerError> {
        let mut created_user_dir = None;
        if !has_desktop_entry() {
            let dir = user_applications_dir().ok_or(HandlerError::DesktopEntryMissing)?;
            let exe = std::env::current_exe()
                .and_then(|path| path.canonicalize())
                .map_err(|_| HandlerError::DesktopEntryMissing)?;
            if !exe.is_file() {
                return Err(HandlerError::DesktopEntryMissing);
            }
            write_user_desktop_entry(&dir, &exe)?;
            created_user_dir = Some(dir);
        }
        let xdg_mime = find_xdg_mime().ok_or(HandlerError::NotSupported)?;
        let status = Command::new(xdg_mime)
            .args(["default", DESKTOP_ID, "x-scheme-handler/afirma"])
            .output()
            .map_err(|_| HandlerError::Failed)?;
        if !status.status.success() {
            return Err(HandlerError::Failed);
        }
        if let (Some(dir), Some(updater)) = (created_user_dir, find_update_desktop_database()) {
            let _ = Command::new(updater).arg(dir).output();
        }
        Ok(inspect())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_xdg_mime_default_handler_output() {
            assert_eq!(parse_query_output(""), HandlerState::NotRegistered);
            assert_eq!(
                parse_query_output("firmica.desktop\n"),
                HandlerState::FirmicaActive
            );
            assert_eq!(
                parse_query_output("afirma.desktop\n"),
                HandlerState::OtherHandler("afirma.desktop".to_owned())
            );
        }

        #[test]
        fn escapes_desktop_entry_exec_paths_and_rejects_control_chars() {
            let simple = format_desktop_entry(Path::new("/opt/firmica/firmica")).unwrap();
            assert!(simple.contains("Exec=/opt/firmica/firmica %u\n"));
            assert!(simple.contains("MimeType=x-scheme-handler/afirma;\n"));

            let spaced =
                format_desktop_entry(Path::new("/home/user/My Apps/firmica 100%")).unwrap();
            assert!(spaced.contains("Exec=\"/home/user/My Apps/firmica 100%%\" %u\n"));

            assert!(format_desktop_entry(Path::new("/tmp/bad\nline")).is_none());
        }

        #[test]
        fn writes_user_desktop_entry_and_refuses_symlinks() {
            let dir = tempfile::tempdir().unwrap();
            let written =
                write_user_desktop_entry(dir.path(), Path::new("/usr/bin/firmica")).unwrap();
            assert_eq!(written, dir.path().join("firmica.desktop"));
            let text = fs::read_to_string(&written).unwrap();
            assert!(text.contains("Exec=/usr/bin/firmica %u\n"));

            let link_dir = tempfile::tempdir().unwrap();
            let link = link_dir.path().join("firmica.desktop");
            std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
            assert_eq!(
                write_user_desktop_entry(link_dir.path(), Path::new("/usr/bin/firmica")),
                Err(HandlerError::Failed)
            );
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::path::Path;

    fn system_exe(name: &str) -> Option<PathBuf> {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from)?;
        if !root.is_absolute() {
            return None;
        }
        let path = root.join("System32").join(name);
        path.is_file().then_some(path)
    }

    fn query_command(reg: &Path, key: &str) -> Option<String> {
        let output = Command::new(reg)
            .args(["query", key, "/ve"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout.lines().find_map(|line| {
            let (_, value) = line.split_once("REG_SZ")?;
            let trimmed = value.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        })
    }

    pub(super) fn inspect() -> HandlerState {
        let Some(reg) = system_exe("reg.exe") else {
            return HandlerState::Unavailable;
        };
        let current_exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok())
            .map(|p| p.to_string_lossy().to_ascii_lowercase());
        if let Some(cmd) = query_command(&reg, r"HKCR\afirma\shell\open\command") {
            let lower = cmd.to_ascii_lowercase();
            if lower.contains("firmica.exe")
                || current_exe
                    .as_deref()
                    .is_some_and(|exe| lower.contains(exe))
            {
                return HandlerState::FirmicaActive;
            }
            return HandlerState::OtherHandler(cmd);
        }
        if query_command(
            &reg,
            r"HKCU\Software\Classes\Firmica.afirma\shell\open\command",
        )
        .is_some()
        {
            return HandlerState::FirmicaActive;
        }
        HandlerState::NotRegistered
    }

    pub(super) fn set_default() -> Result<HandlerState, HandlerError> {
        let powershell = system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
            .ok_or(HandlerError::NotSupported)?;
        let exe = std::env::current_exe().map_err(|_| HandlerError::Failed)?;
        let dir = exe.parent().ok_or(HandlerError::Failed)?;
        let script = dir.join("handler.ps1");
        if !script.is_file() {
            return Err(HandlerError::DesktopEntryMissing);
        }
        let output = Command::new(powershell)
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&script)
            .args(["-Action", "Install"])
            .output()
            .map_err(|_| HandlerError::Failed)?;
        if !output.status.success() {
            return Err(HandlerError::Failed);
        }
        Ok(inspect())
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    pub(super) fn inspect() -> HandlerState {
        let Ok(exe) = std::env::current_exe() else {
            return HandlerState::Unavailable;
        };
        let plist = exe
            .parent()
            .and_then(|macos| macos.parent())
            .map(|contents| contents.join("Info.plist"));
        let Some(plist) = plist.filter(|p| p.is_file()) else {
            return HandlerState::NotRegistered;
        };
        match std::fs::read_to_string(plist) {
            Ok(text) if text.contains("<string>afirma</string>") => HandlerState::FirmicaActive,
            Ok(_) => HandlerState::NotRegistered,
            Err(_) => HandlerState::Unavailable,
        }
    }
}
