//! Explicit user import of a PKCS#12 / PFX personal certificate into the native OS store.
//!
//! - **Linux**: Imports into the per-user shared SQL NSS database (`~/.pki/nssdb`,
//!   initializing it with `certutil` if absent) using `pk12util -w <0o600_temp_file>`.
//!   Passwords are never passed on command-line arguments and ephemeral files are
//!   overwritten and removed before returning.
//! - **Windows**: Imports into `Cert:\CurrentUser\My` via PowerShell reading the
//!   password exclusively over an anonymous stdin pipe (never on command-line args
//!   or environment variables).
//! - **macOS**: Returns [`ImportError::NotSupportedOnPlatform`] rather than exposing
//!   passwords on CLI arguments (`security import -P`); users can double-click `.p12`
//!   files to import them directly in Keychain Access or use them directly in Firmica.

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use crate::signing::{read_bounded, Error as SigningError};
use firmica_validation::assess_document_signing;
use openssl::pkcs12::Pkcs12;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use secrecy::ExposeSecretMut;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::{path::Path, time::SystemTime};

/// Maximum accepted size of a `.p12` / `.pfx` archive for native store import (1 MiB).
pub const MAX_PKCS12_IMPORT_BYTES: usize = 1024 * 1024;

/// Summary of an imported PKCS#12 certificate returned to the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedCertificate {
    /// Subject common name or DN, when the archive was parsed locally.
    pub holder: Option<String>,
    /// Issuer common name or DN, when the archive was parsed locally.
    pub issuer: Option<String>,
    /// Human-readable destination store label.
    pub destination: String,
}

/// Static failures for native PKCS#12 import; never contains passwords or key bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    /// Input path could not be read or was not a regular non-symlink file.
    ReadInput,
    /// Input archive exceeds [`MAX_PKCS12_IMPORT_BYTES`].
    InputTooLarge,
    /// Input bytes are not a valid DER PKCS#12 structure.
    InvalidArchive,
    /// Password contains unsupported line-break or NUL control characters.
    InvalidPasswordFormat,
    /// Archive decrypted cleanly but does not contain both a private key and leaf certificate.
    MissingPrivateKey,
    /// Required platform tool (`pk12util` / `certutil` on Linux, `powershell.exe` on Windows) is unavailable.
    ToolUnavailable,
    /// Automatic native store import is not supported on this platform.
    NotSupportedOnPlatform,
    /// Native store import failed (wrong password, locked NSS database, or OS rejection).
    OperationFailed,
}

/// Whether one-click native store import is supported on the current operating system.
pub const fn is_supported() -> bool {
    cfg!(any(target_os = "linux", windows))
}

/// Validate a `.p12`/`.pfx` file on disk and import it into the current user's native store.
///
/// Perform this blocking work off the UI thread.
pub fn import_pkcs12_file(
    path: &Path,
    password: &SecretString,
) -> Result<ImportedCertificate, ImportError> {
    if !is_supported() {
        return Err(ImportError::NotSupportedOnPlatform);
    }
    validate_password(password)?;
    let bytes = read_pkcs12_nofollow(path)?;
    let preview = inspect_pkcs12(&bytes, password)?;
    let destination = import_platform_bytes(&bytes, password)?;
    Ok(ImportedCertificate {
        holder: preview.0,
        issuer: preview.1,
        destination,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_pkcs12_nofollow(path: &Path) -> Result<SecretBox<Vec<u8>>, ImportError> {
    use rustix::fs::{open, Mode, OFlags};
    use std::io::Read;

    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW;
    let mut file =
        std::fs::File::from(open(path, flags, Mode::empty()).map_err(|_| ImportError::ReadInput)?);
    let metadata = file.metadata().map_err(|_| ImportError::ReadInput)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(ImportError::ReadInput);
    }
    if metadata.len() > MAX_PKCS12_IMPORT_BYTES as u64 {
        return Err(ImportError::InputTooLarge);
    }
    let mut bytes = SecretBox::new(Box::new(vec![0u8; MAX_PKCS12_IMPORT_BYTES + 1]));
    let mut len = 0;
    loop {
        match file.read(&mut bytes.expose_secret_mut()[len..]) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ImportError::ReadInput),
        }
        if len > MAX_PKCS12_IMPORT_BYTES {
            return Err(ImportError::InputTooLarge);
        }
    }
    bytes.expose_secret_mut().truncate(len);
    Ok(bytes)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_pkcs12_nofollow(path: &Path) -> Result<SecretBox<Vec<u8>>, ImportError> {
    read_bounded(path, MAX_PKCS12_IMPORT_BYTES).map_err(|err| match err {
        SigningError::InputTooLarge => ImportError::InputTooLarge,
        _ => ImportError::ReadInput,
    })
}

fn validate_password(password: &SecretString) -> Result<(), ImportError> {
    if password
        .expose_secret()
        .chars()
        .any(|ch| matches!(ch, '\n' | '\r' | '\0'))
    {
        return Err(ImportError::InvalidPasswordFormat);
    }
    Ok(())
}

/// Validate DER PKCS#12 structure and, when OpenSSL's active provider can decrypt it,
/// verify that both private key and leaf certificate are present and extract display names.
///
/// Legacy RC2/SHA1 archives that OpenSSL 3's default provider cannot decrypt still pass
/// structural DER validation so the native store tool (NSS `pk12util` or Windows
/// `Import-PfxCertificate`) can decrypt and verify the password authoritatively.
fn inspect_pkcs12(
    bytes: &SecretBox<Vec<u8>>,
    password: &SecretString,
) -> Result<(Option<String>, Option<String>), ImportError> {
    let archive =
        Pkcs12::from_der(bytes.expose_secret()).map_err(|_| ImportError::InvalidArchive)?;
    let Ok(parsed) = archive.parse2(password.expose_secret()) else {
        return Ok((None, None));
    };
    if parsed.pkey.is_none() {
        return Err(ImportError::MissingPrivateKey);
    }
    let Some(cert) = parsed.cert else {
        return Err(ImportError::MissingPrivateKey);
    };
    let Ok(der) = cert.to_der() else {
        return Ok((None, None));
    };
    let Ok(assessment) = assess_document_signing(&der, SystemTime::now()) else {
        return Ok((None, None));
    };
    let holder = Some(
        assessment
            .subject_name()
            .unwrap_or(assessment.subject())
            .to_owned(),
    );
    let issuer = Some(
        assessment
            .issuer_name()
            .unwrap_or(assessment.issuer())
            .to_owned(),
    );
    Ok((holder, issuer))
}

#[cfg(target_os = "linux")]
fn import_platform_bytes(
    bytes: &SecretBox<Vec<u8>>,
    password: &SecretString,
) -> Result<String, ImportError> {
    let db_dir = linux::default_shared_nss_dir()?;
    linux::import_into_nss_dir(&db_dir, bytes, password)?;
    Ok(db_dir.display().to_string())
}

#[cfg(windows)]
fn import_platform_bytes(
    bytes: &SecretBox<Vec<u8>>,
    password: &SecretString,
) -> Result<String, ImportError> {
    windows_impl::import_into_current_user(bytes, password)?;
    Ok("Cert:\\CurrentUser\\My".to_owned())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn import_platform_bytes(
    _bytes: &SecretBox<Vec<u8>>,
    _password: &SecretString,
) -> Result<String, ImportError> {
    Err(ImportError::NotSupportedOnPlatform)
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! Linux NSS SQL database PKCS#12 import helpers.

    use super::{inspect_pkcs12, validate_password, ImportError, ImportedCertificate};
    use secrecy::{ExposeSecret, SecretBox, SecretString};
    use std::{
        fs::{self, OpenOptions},
        io::{Seek, SeekFrom, Write},
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        path::{Path, PathBuf},
        process::{Command, Stdio},
    };

    const PK12UTIL_PATHS: &[&str] = &[
        "/usr/bin/pk12util",
        "/bin/pk12util",
        "/usr/local/bin/pk12util",
    ];
    const CERTUTIL_PATHS: &[&str] = &[
        "/usr/bin/certutil",
        "/bin/certutil",
        "/usr/local/bin/certutil",
    ];

    fn find_tool(paths: &[&str]) -> Option<PathBuf> {
        paths
            .iter()
            .map(PathBuf::from)
            .find(|candidate| candidate.is_file())
    }

    pub(super) fn default_shared_nss_dir() -> Result<PathBuf, ImportError> {
        if let Some(existing) = crate::nss_config::shared_database() {
            if let Some(home) = std::env::home_dir() {
                if existing.starts_with(&home) {
                    return Ok(existing);
                }
            }
        }
        let home = std::env::home_dir().ok_or(ImportError::OperationFailed)?;
        Ok(home.join(".pki").join("nssdb"))
    }

    /// Import a validated PKCS#12 byte buffer into a specific Linux SQL NSS database
    /// directory, initializing the database with `certutil` if absent.
    pub fn import_bytes_into_nss_dir(
        db_dir: &Path,
        pkcs12_bytes: &[u8],
        password: &SecretString,
    ) -> Result<ImportedCertificate, ImportError> {
        if pkcs12_bytes.len() > super::MAX_PKCS12_IMPORT_BYTES {
            return Err(ImportError::InputTooLarge);
        }
        validate_password(password)?;
        let secret_bytes = SecretBox::new(Box::new(pkcs12_bytes.to_vec()));
        let (holder, issuer) = inspect_pkcs12(&secret_bytes, password)?;
        import_into_nss_dir(db_dir, &secret_bytes, password)?;
        Ok(ImportedCertificate {
            holder,
            issuer,
            destination: db_dir.display().to_string(),
        })
    }

    pub(super) fn import_into_nss_dir(
        db_dir: &Path,
        bytes: &SecretBox<Vec<u8>>,
        password: &SecretString,
    ) -> Result<(), ImportError> {
        let pk12util = find_tool(PK12UTIL_PATHS).ok_or(ImportError::ToolUnavailable)?;
        let certutil = find_tool(CERTUTIL_PATHS).ok_or(ImportError::ToolUnavailable)?;

        ensure_private_nss_db(&certutil, db_dir)?;

        let staging = tempfile::Builder::new()
            .prefix("firmica-p12-")
            .tempdir()
            .map_err(|_| ImportError::OperationFailed)?;
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))
            .map_err(|_| ImportError::OperationFailed)?;

        let p12_path = staging.path().join("import.p12");
        let pw_path = staging.path().join("pw.txt");

        let _p12_guard = EphemeralSecretFile::write(&p12_path, bytes.expose_secret())?;
        let mut pw_buf = Vec::with_capacity(password.expose_secret().len() + 1);
        pw_buf.extend_from_slice(password.expose_secret().as_bytes());
        pw_buf.push(b'\n');
        let _pw_guard = EphemeralSecretFile::write(&pw_path, &pw_buf)?;
        pw_buf.fill(0);

        let status = Command::new(&pk12util)
            .current_dir(db_dir)
            .args(["-i"])
            .arg(&p12_path)
            .args(["-d", "sql:.", "-w"])
            .arg(&pw_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| ImportError::OperationFailed)?;

        if !status.success() {
            return Err(ImportError::OperationFailed);
        }
        Ok(())
    }

    fn ensure_private_nss_db(certutil: &Path, db_dir: &Path) -> Result<(), ImportError> {
        if let Ok(meta) = fs::symlink_metadata(db_dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ImportError::OperationFailed);
            }
        } else {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(db_dir)
                .map_err(|_| ImportError::OperationFailed)?;
        }
        let cert9 = db_dir.join("cert9.db");
        let key4 = db_dir.join("key4.db");
        if cert9.is_file() && key4.is_file() {
            return Ok(());
        }
        let status = Command::new(certutil)
            .current_dir(db_dir)
            .args(["-N", "-d", "sql:.", "--empty-password"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| ImportError::OperationFailed)?;
        if !status.success() {
            return Err(ImportError::OperationFailed);
        }
        Ok(())
    }

    struct EphemeralSecretFile {
        path: PathBuf,
        len: usize,
    }

    impl EphemeralSecretFile {
        fn write(path: &Path, data: &[u8]) -> Result<Self, ImportError> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .map_err(|_| ImportError::OperationFailed)?;
            file.write_all(data)
                .and_then(|()| file.flush())
                .map_err(|_| ImportError::OperationFailed)?;
            Ok(Self {
                path: path.to_path_buf(),
                len: data.len(),
            })
        }
    }

    impl Drop for EphemeralSecretFile {
        fn drop(&mut self) {
            if let Ok(mut file) = OpenOptions::new().write(true).open(&self.path) {
                let _ = file.seek(SeekFrom::Start(0));
                let _ = file.write_all(&vec![0u8; self.len]);
                let _ = file.flush();
            }
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::ImportError;
    use secrecy::{ExposeSecret, SecretBox, SecretString};
    use std::{
        fs::{self, OpenOptions},
        io::{Seek, SeekFrom, Write},
        path::PathBuf,
        process::{Command, Stdio},
    };

    const SCRIPT: &str = "$ErrorActionPreference='Stop'; \
$pw=[Console]::In.ReadLine(); \
if ($null -eq $pw) { $pw='' }; \
$sec = if ($pw.Length -gt 0) { ConvertTo-SecureString -String $pw -AsPlainText -Force } else { New-Object System.Security.SecureString }; \
Import-PfxCertificate -FilePath $env:FIRMICA_PFX_PATH -CertStoreLocation Cert:\\CurrentUser\\My -Password $sec | Out-Null";

    pub(super) fn import_into_current_user(
        bytes: &SecretBox<Vec<u8>>,
        password: &SecretString,
    ) -> Result<(), ImportError> {
        let staging = tempfile::Builder::new()
            .prefix("firmica-p12-")
            .tempdir()
            .map_err(|_| ImportError::OperationFailed)?;
        let pfx_path = staging.path().join("import.pfx");
        let _guard = EphemeralPfxFile::write(&pfx_path, bytes.expose_secret())?;

        let mut child = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                SCRIPT,
            ])
            .env("FIRMICA_PFX_PATH", &pfx_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    ImportError::ToolUnavailable
                } else {
                    ImportError::OperationFailed
                }
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            let mut line = Vec::with_capacity(password.expose_secret().len() + 1);
            line.extend_from_slice(password.expose_secret().as_bytes());
            line.push(b'\n');
            let write_result = stdin.write_all(&line).and_then(|()| stdin.flush());
            line.fill(0);
            write_result.map_err(|_| ImportError::OperationFailed)?;
        }

        let status = child.wait().map_err(|_| ImportError::OperationFailed)?;
        if !status.success() {
            return Err(ImportError::OperationFailed);
        }
        Ok(())
    }

    struct EphemeralPfxFile {
        path: PathBuf,
        len: usize,
    }

    impl EphemeralPfxFile {
        fn write(path: &PathBuf, data: &[u8]) -> Result<Self, ImportError> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)
                .map_err(|_| ImportError::OperationFailed)?;
            file.write_all(data)
                .and_then(|()| file.flush())
                .map_err(|_| ImportError::OperationFailed)?;
            Ok(Self {
                path: path.clone(),
                len: data.len(),
            })
        }
    }

    impl Drop for EphemeralPfxFile {
        fn drop(&mut self) {
            if let Ok(mut file) = OpenOptions::new().write(true).open(&self.path) {
                let _ = file.seek(SeekFrom::Start(0));
                let _ = file.write_all(&vec![0u8; self.len]);
                let _ = file.flush();
            }
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_validation_rejects_control_characters() {
        assert!(validate_password(&SecretString::from("s3cr3t! #")).is_ok());
        assert!(validate_password(&SecretString::from("")).is_ok());
        assert_eq!(
            validate_password(&SecretString::from("bad\npass")),
            Err(ImportError::InvalidPasswordFormat)
        );
        assert_eq!(
            validate_password(&SecretString::from("bad\rpass")),
            Err(ImportError::InvalidPasswordFormat)
        );
        assert_eq!(
            validate_password(&SecretString::from("bad\0pass")),
            Err(ImportError::InvalidPasswordFormat)
        );
    }

    #[test]
    fn inspect_pkcs12_rejects_non_der_bytes() {
        let garbage = SecretBox::new(Box::new(b"not a pkcs12 file".to_vec()));
        assert_eq!(
            inspect_pkcs12(&garbage, &SecretString::from("pw")),
            Err(ImportError::InvalidArchive)
        );
    }
}
