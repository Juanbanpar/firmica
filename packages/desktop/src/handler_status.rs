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
    use std::path::Path;

    const XDG_MIME_PATHS: &[&str] = &["/usr/bin/xdg-mime", "/bin/xdg-mime"];
    const DESKTOP_ID: &str = "firmica.desktop";

    fn find_xdg_mime() -> Option<PathBuf> {
        XDG_MIME_PATHS
            .iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
    }

    fn has_desktop_entry() -> bool {
        if Path::new("/usr/share/applications/firmica.desktop").is_file()
            || Path::new("/usr/local/share/applications/firmica.desktop").is_file()
        {
            return true;
        }
        std::env::home_dir()
            .map(|home| home.join(".local/share/applications/firmica.desktop"))
            .is_some_and(|path| path.is_file())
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
        if !has_desktop_entry() {
            return Err(HandlerError::DesktopEntryMissing);
        }
        let xdg_mime = find_xdg_mime().ok_or(HandlerError::NotSupported)?;
        let status = Command::new(xdg_mime)
            .args(["default", DESKTOP_ID, "x-scheme-handler/afirma"])
            .output()
            .map_err(|_| HandlerError::Failed)?;
        if !status.status.success() {
            return Err(HandlerError::Failed);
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
